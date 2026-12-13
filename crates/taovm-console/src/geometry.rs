// @author kongweiguang
//! 缩放与留白（letterbox）坐标换算：窗口像素 → 来宾像素 → QMP 绝对轴 0..32767。
//!
//! 为什么需要这一层：控制台窗口几乎不会和来宾分辨率等比。直接按窗口比例发绝对坐标，
//! 会因为留白和取整把点击落到错误控件上（尤其菜单栏、窗口边缘、缩放按钮）。因此：
//! 1. 先按"等比铺满 + 居中留白"算出来宾画面在窗口里的矩形；
//! 2. 落在留白里的点一律拒绝，而不是折算成边缘像素；
//! 3. 来宾像素再映射到 0..32767，且首尾像素必须能精确命中 0 与 32767。
//!
//! 约定：视口尺寸使用**设备像素**（已乘 DPR）。125%/200% 缩放由 UI 层换算好再传入，
//! 本层不做 DPI 推理——DPI 信息在 UI 侧才完整（多显示器不同 DPI）。

use crate::error::{ConsoleError, InputFail, Result};

/// QMP 绝对指针的轴上限（含）。参考实现同样使用 0..32767。
pub const ABSOLUTE_AXIS_MAX: u16 = 32767;

/// 控制台视口（窗口里用于显示来宾画面的区域），单位是设备像素。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Viewport {
    /// 可用宽度（设备像素）。
    pub width: f64,
    /// 可用高度（设备像素）。
    pub height: f64,
}

impl Viewport {
    /// 校验视口尺寸。NaN/无穷/非正数都视为"还没有布局"，直接拒绝，
    /// 否则后续换算会得到 NaN 或负数坐标并被静默取整成 0。
    pub fn new(width: f64, height: f64) -> Result<Self> {
        if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
            return Err(ConsoleError::input(
                InputFail::NoViewport,
                false,
                format!("viewport {width}x{height} is not a positive finite size"),
            ));
        }
        Ok(Viewport { width, height })
    }
}

/// 窗口内的一个点，单位是设备像素，原点在视口左上角。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewportPoint {
    /// 相对视口左边的设备像素。
    pub x: f64,
    /// 相对视口顶边的设备像素。
    pub y: f64,
}

/// 来宾画面上的一个像素（左上角为 0,0）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestPoint {
    /// 来宾画面列索引（0 起）。
    pub x: u32,
    /// 来宾画面行索引（0 起）。
    pub y: u32,
}

/// 来宾画面在视口里的矩形（用于 UI 画黑边、判断命中区域与截图裁剪）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GuestRect {
    /// 左边距（设备像素，留白宽度）。
    pub x: f64,
    /// 上边距（设备像素）。
    pub y: f64,
    /// 绘制宽度（设备像素）。
    pub width: f64,
    /// 绘制高度（设备像素）。
    pub height: f64,
}

/// 一次布局换算的结果：缩放比例 + 居心留白偏移。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewportFit {
    viewport_width: f64,
    viewport_height: f64,
    guest_width: u32,
    guest_height: u32,
    scale: f64,
    offset_x: f64,
    offset_y: f64,
    /// 实际绘制宽高。单独存下来是为了让"右边界是否属于留白"判定不受
    /// `guest * scale` 的浮点尾差影响（例如 1280.0000000000002 会吞掉右边界）。
    drawn_width: f64,
    drawn_height: f64,
}

impl ViewportFit {
    /// 等比铺满并居中：`scale = min(vw/gw, vh/gh)`。
    ///
    /// 为什么不用"拉伸铺满"：拉伸会让圆形变椭圆，还会让点击位置与画面内容错位；
    /// 控制台宁可在短边留黑边，也不改变纵横比。
    pub fn fit(viewport: Viewport, guest_width: u32, guest_height: u32) -> Result<Self> {
        if guest_width == 0 || guest_height == 0 {
            return Err(ConsoleError::input(
                InputFail::NoViewport,
                false,
                "guest frame has a zero dimension",
            ));
        }
        let scale = (viewport.width / f64::from(guest_width))
            .min(viewport.height / f64::from(guest_height));
        if !scale.is_finite() || scale <= 0.0 {
            return Err(ConsoleError::input(
                InputFail::NoViewport,
                false,
                "computed scale is not a positive finite number",
            ));
        }
        // 绘制尺寸不得超过视口：浮点乘法的尾差会把缩放轴算出 1280.0000000000002，
        // 若直接使用，右边界（x == viewport.width）会被误判为"来宾区域内"。
        let drawn_width = (f64::from(guest_width) * scale).min(viewport.width);
        let drawn_height = (f64::from(guest_height) * scale).min(viewport.height);
        let offset_x = ((viewport.width - drawn_width) / 2.0).max(0.0);
        let offset_y = ((viewport.height - drawn_height) / 2.0).max(0.0);
        Ok(ViewportFit {
            viewport_width: viewport.width,
            viewport_height: viewport.height,
            guest_width,
            guest_height,
            scale,
            offset_x,
            offset_y,
            drawn_width,
            drawn_height,
        })
    }

    /// 缩放比例（设备像素 / 来宾像素）。
    pub fn scale(&self) -> f64 {
        self.scale
    }

    /// 推算所用的来宾画面宽度。
    pub fn guest_width(&self) -> u32 {
        self.guest_width
    }

    /// 推算所用的来宾画面高度。
    pub fn guest_height(&self) -> u32 {
        self.guest_height
    }

    /// 来宾画面在视口里的矩形，供 UI 绘制与命中提示使用。
    pub fn guest_rect(&self) -> GuestRect {
        GuestRect {
            x: self.offset_x,
            y: self.offset_y,
            width: self.drawn_width,
            height: self.drawn_height,
        }
    }

    /// 窗口点 → 来宾像素。留白区域返回 `OutsideGuestArea`。
    ///
    /// 边界采用半开区间 `[offset, offset + extent)`：右/下边缘的最后一个设备像素属于
    /// 来宾，正好等于右边界的点属于留白。这样窗口边框上的拖拽不会被折算成"最右列"。
    pub fn to_guest(&self, point: ViewportPoint) -> Result<GuestPoint> {
        if !point.x.is_finite() || !point.y.is_finite() {
            return Err(ConsoleError::input(
                InputFail::OutsideGuestArea,
                false,
                "pointer coordinate is not finite",
            ));
        }
        let drawn_width = self.drawn_width;
        let drawn_height = self.drawn_height;
        let inside_x = point.x >= self.offset_x && point.x < self.offset_x + drawn_width;
        let inside_y = point.y >= self.offset_y && point.y < self.offset_y + drawn_height;
        if !inside_x || !inside_y {
            return Err(ConsoleError::input(
                InputFail::OutsideGuestArea,
                false,
                format!(
                    "({}, {}) is outside the guest rect {}x{} at ({}, {})",
                    point.x, point.y, drawn_width, drawn_height, self.offset_x, self.offset_y
                ),
            ));
        }
        let guest_x = pixel_floor((point.x - self.offset_x) / self.scale);
        let guest_y = pixel_floor((point.y - self.offset_y) / self.scale);
        Ok(GuestPoint {
            // 浮点除法在右/下边缘可能得到 extent 本身，钳到最后一列是唯一安全选择。
            x: clamp_pixel(guest_x, self.guest_width),
            y: clamp_pixel(guest_y, self.guest_height),
        })
    }

    /// 窗口点 → QMP 绝对轴 `(x, y)`。留白与非法点直接拒绝，不做静默钳位。
    pub fn to_absolute(&self, point: ViewportPoint) -> Result<(u16, u16)> {
        let guest = self.to_guest(point)?;
        Ok((
            axis_from_guest(guest.x, self.guest_width),
            axis_from_guest(guest.y, self.guest_height),
        ))
    }

    /// 视口尺寸（只读，证据 JSON 里要回填实际值）。
    pub fn viewport(&self) -> Viewport {
        Viewport {
            width: self.viewport_width,
            height: self.viewport_height,
        }
    }
}

/// 来宾像素 → 绝对轴值。
///
/// 为什么用 `pixel * 32767 / (extent - 1)` 而不是 `pixel * 32768 / extent`：后者会让
/// 最后一列永远到不了 32767，屏幕右侧的菜单栏图标与缩放按钮点不到。代价是中间像素
/// 最多偏移 1/32767 个轴单位（亚像素级），远小于一次采样误差。
pub fn axis_from_guest(pixel: u32, extent: u32) -> u16 {
    if extent <= 1 {
        return 0;
    }
    let numerator = u64::from(pixel) * u64::from(ABSOLUTE_AXIS_MAX);
    let denominator = u64::from(extent - 1);
    // 四舍五入：加上半个分母再整除，避免中段整体偏低。
    let value = (numerator + denominator / 2) / denominator;
    value.min(u64::from(ABSOLUTE_AXIS_MAX)) as u16
}

/// 像素取整：先加一个极小 epsilon 再 floor。
///
/// 为什么需要它：`offset` 与 `scale` 都是浮点除法算出来的，恰好落在像素边界上的点
/// 可能得到 539.9999999999999，直接 floor 会退到上一像素，让"点正中"变成偏一格。
/// epsilon 只有 1e-9 像素，不会把真正的 539.6 抬成 540。
fn pixel_floor(value: f64) -> f64 {
    (value + 1e-9).floor()
}

fn clamp_pixel(value: f64, extent: u32) -> u32 {
    if value < 0.0 {
        return 0;
    }
    if value >= f64::from(extent) {
        return extent - 1;
    }
    value as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 等比铺满：1440x900 的来宾画面放进 1280x800 的视口后没有留白（比例相同）。
    #[test]
    fn same_aspect_ratio_has_no_letterbox() {
        let fit = ViewportFit::fit(Viewport::new(1280.0, 800.0).expect("viewport"), 1440, 900)
            .expect("fit");
        let rect = fit.guest_rect();
        assert!((rect.x - 0.0).abs() < 1e-9);
        assert!((rect.y - 0.0).abs() < 1e-9);
        assert!((rect.width - 1280.0).abs() < 1e-9);
        assert!((rect.height - 800.0).abs() < 1e-9);
        assert!((fit.scale() - 1280.0 / 1440.0).abs() < 1e-12);
    }

    /// 宽视口 + 4:3 来宾：左右留白，纵向铺满；留白区域的点击必须被拒绝。
    #[test]
    fn wider_viewport_letterboxes_left_and_right() {
        let fit = ViewportFit::fit(Viewport::new(1000.0, 750.0).expect("viewport"), 800, 600)
            .expect("fit");
        let rect = fit.guest_rect();
        assert!((rect.x - 0.0).abs() < 1e-9);
        assert!((rect.width - 1000.0).abs() < 1e-9);
        // 高度 750 = 600 * 1.25，正好铺满。
        assert!((rect.height - 750.0).abs() < 1e-9);

        let fit_square =
            ViewportFit::fit(Viewport::new(1000.0, 1000.0).expect("viewport"), 800, 600)
                .expect("fit");
        let rect = fit_square.guest_rect();
        assert!((rect.y - 125.0).abs() < 1e-9);
        assert!((rect.height - 750.0).abs() < 1e-9);
        let err = fit_square
            .to_guest(ViewportPoint { x: 500.0, y: 100.0 })
            .expect_err("letterbox");
        assert_eq!(err.code(), "pointer_outside_guest_area");
    }

    /// 中段换算：1000x1000 视口里的 (500, 500) 对应 800x600 来宾的 (400, 300)。
    #[test]
    fn maps_center_and_axis_values() {
        let fit = ViewportFit::fit(Viewport::new(1000.0, 1000.0).expect("viewport"), 800, 600)
            .expect("fit");
        let guest = fit
            .to_guest(ViewportPoint { x: 500.0, y: 500.0 })
            .expect("inside");
        assert_eq!(guest, GuestPoint { x: 400, y: 300 });
        let absolute = fit
            .to_absolute(ViewportPoint { x: 500.0, y: 500.0 })
            .expect("inside");
        assert_eq!(absolute.0, axis_from_guest(400, 800));
        assert_eq!(absolute.1, axis_from_guest(300, 600));
    }

    /// 首尾像素必须能精确命中 0 与 32767，否则边缘控件（菜单栏、缩放柄）点不中。
    #[test]
    fn first_and_last_pixel_reach_axis_limits() {
        assert_eq!(axis_from_guest(0, 1920), 0);
        assert_eq!(axis_from_guest(1919, 1920), ABSOLUTE_AXIS_MAX);
        assert_eq!(axis_from_guest(0, 1), 0);
        assert_eq!(axis_from_guest(5, 1), 0);
        // 单调递增：中间不能出现跳动或回退。
        let mut previous = 0u16;
        for pixel in 0..1920u32 {
            let value = axis_from_guest(pixel, 1920);
            assert!(value >= previous);
            previous = value;
        }
    }

    /// 高 DPI 场景：2880x1620 的帧放进 1280x720 视口，缩放约 0.444，四角都命中。
    #[test]
    fn scales_high_dpi_frames_both_ways() {
        let fit = ViewportFit::fit(Viewport::new(1280.0, 720.0).expect("viewport"), 2880, 1620)
            .expect("fit");
        assert!((fit.scale() - 1280.0 / 2880.0).abs() < 1e-12);
        assert_eq!(
            fit.to_guest(ViewportPoint { x: 0.0, y: 0.0 })
                .expect("top left"),
            GuestPoint { x: 0, y: 0 }
        );
        // 视口右下角最后一个像素（1279, 719）必须落在来宾画面内。
        let bottom_right = fit
            .to_guest(ViewportPoint {
                x: 1279.0,
                y: 719.0,
            })
            .expect("bottom right");
        assert!(bottom_right.x < 2880 && bottom_right.y < 1620);
        // 正好等于右边界属于留白（半开区间），不能折算成最后一列。
        assert!(
            fit.to_guest(ViewportPoint {
                x: 1280.0,
                y: 719.0
            })
            .is_err()
        );
    }

    /// 竖屏来宾：上下不留白、左右留白，命中判断与比例都要正确。
    #[test]
    fn portrait_guest_is_centered_horizontally() {
        let fit = ViewportFit::fit(Viewport::new(800.0, 800.0).expect("viewport"), 1080, 1920)
            .expect("fit");
        let rect = fit.guest_rect();
        assert!((rect.width - 450.0).abs() < 1e-9);
        assert!((rect.x - 175.0).abs() < 1e-9);
        assert!((rect.height - 800.0).abs() < 1e-9);
        assert!(fit.to_guest(ViewportPoint { x: 100.0, y: 400.0 }).is_err());
        let center = fit
            .to_guest(ViewportPoint { x: 400.0, y: 400.0 })
            .expect("inside");
        assert_eq!(center, GuestPoint { x: 540, y: 960 });
    }

    /// 非法视口与零尺寸帧必须在换算前拒绝，不能产生 NaN 坐标。
    #[test]
    fn rejects_invalid_geometry() {
        assert_eq!(
            Viewport::new(0.0, 800.0).expect_err("zero").code(),
            "input_no_viewport"
        );
        assert!(Viewport::new(f64::NAN, 800.0).is_err());
        let viewport = Viewport::new(1280.0, 720.0).expect("viewport");
        assert_eq!(
            ViewportFit::fit(viewport, 0, 720)
                .expect_err("zero frame")
                .code(),
            "input_no_viewport"
        );
        let fit = ViewportFit::fit(viewport, 1280, 720).expect("fit");
        assert!(
            fit.to_guest(ViewportPoint {
                x: f64::NAN,
                y: 1.0
            })
            .is_err()
        );
    }
}
