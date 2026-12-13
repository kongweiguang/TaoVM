// @author kongweiguang

//! Workbench actions shared by keybindings, menus and buttons.
//!
//! Appearance actions are handled globally by [`crate::appearance`], because a
//! dropdown menu owns focus while it is open. Window-local actions are handled
//! by the active workbench/wizard/settings root, so they only affect the window
//! that has focus.

gpui_kit::actions!(
    taovm,
    [
        ToggleSidebar,
        FocusSearch,
        NewMachine,
        RenameSelected,
        ShowAbout,
        CloseOverlay,
        SwitchToLight,
        SwitchToDark,
        FollowSystem,
        CycleAppearance,
    ]
);
