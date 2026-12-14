// @author kongweiguang
//! 跨连接可恢复共享文件传输。
//!
//! 只有挂载文件传输会进入本模块；剪贴板附件属于临时数据，断开即清理。恢复
//! 记录绑定 P12 认证事实（本端/对端机器 UUID、运行代次、角色）与本地挂载
//! 授权，跨连接不会只凭 transfer UUID 放行。真正的权限、路径、目标、尺寸与
//! 摘要复核在 `TransferService` 中完成。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::digest::Digest;
use crate::identity::{EndpointIdentity, Role, SessionGrant};
use crate::mount::MountId;
use crate::path::RelativePath;
use crate::transfer::FileOffer;

/// 可恢复传输方向（本端视角）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDirection {
    /// 本端发送共享文件。
    Send,
    /// 本端接收共享文件。
    Receive,
}

/// 可恢复传输摘要。
///
/// 不含文件名或目标路径；通道只需要 transfer UUID 与续传点，路径留在本地
/// 服务内复核，避免把用户目录写进诊断或对端帧。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverableSummary {
    /// 原传输 UUID。
    pub transfer_id: Uuid,
    /// 本端方向。
    pub direction: RecoveryDirection,
    /// 完整字节数。
    pub byte_len: u64,
    /// 已传输字节数。
    pub transferred_bytes: u64,
    /// 完整内容摘要。
    pub digest: Digest,
    /// 本地挂载标识。
    pub mount_id: MountId,
}

/// 恢复记录必须匹配的认证事实。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryIdentity {
    pub(crate) local: EndpointIdentity,
    pub(crate) peer: EndpointIdentity,
    pub(crate) role: Role,
}

impl RecoveryIdentity {
    /// 从认证会话事实构造。
    pub(crate) fn from_grant(grant: &SessionGrant) -> Self {
        Self {
            local: grant.local,
            peer: grant.peer,
            role: grant.role,
        }
    }
}

/// 接收端恢复记录。
pub(crate) struct IncomingRecovery {
    pub(crate) identity: RecoveryIdentity,
    pub(crate) offer: FileOffer,
    pub(crate) staging_path: PathBuf,
    pub(crate) received: u64,
    pub(crate) next_seq: u64,
    pub(crate) partial_digest: Digest,
    pub(crate) mount_id: MountId,
    /// 进入恢复区的时间；配额满时优先淘汰最旧记录，而不是拒绝新记录。
    pub(crate) retained_at: Instant,
}

/// 发送端恢复记录。
pub(crate) struct OutgoingRecovery {
    pub(crate) identity: RecoveryIdentity,
    pub(crate) offer: FileOffer,
    pub(crate) source_mount: MountId,
    pub(crate) source_path: RelativePath,
    pub(crate) sent_bytes: u64,
    pub(crate) sent_seq: u64,
    pub(crate) mount_id: MountId,
    /// 进入恢复区的时间；配额满时优先淘汰最旧记录。
    pub(crate) retained_at: Instant,
}

/// 一条恢复记录。
pub(crate) enum Recoverable {
    /// 本端已接收部分字节，暂存在恢复目录。
    Incoming(IncomingRecovery),
    /// 本端已发送部分字节，源文件仍在授权挂载内。
    Outgoing(OutgoingRecovery),
}

impl Recoverable {
    /// 传输 UUID。
    pub(crate) fn transfer_id(&self) -> Uuid {
        self.offer().transfer_id
    }

    /// 原 offer。
    pub(crate) fn offer(&self) -> &FileOffer {
        match self {
            Self::Incoming(record) => &record.offer,
            Self::Outgoing(record) => &record.offer,
        }
    }

    /// 认证事实。
    pub(crate) fn identity(&self) -> RecoveryIdentity {
        match self {
            Self::Incoming(record) => record.identity,
            Self::Outgoing(record) => record.identity,
        }
    }

    /// 进入恢复区的时间，用于有界淘汰。
    pub(crate) fn retained_at(&self) -> Instant {
        match self {
            Self::Incoming(record) => record.retained_at,
            Self::Outgoing(record) => record.retained_at,
        }
    }

    /// 本地挂载标识。
    pub(crate) fn mount_id(&self) -> MountId {
        match self {
            Self::Incoming(record) => record.mount_id,
            Self::Outgoing(record) => record.mount_id,
        }
    }

    /// 已传输字节数。
    pub(crate) fn transferred_bytes(&self) -> u64 {
        match self {
            Self::Incoming(record) => record.received,
            Self::Outgoing(record) => record.sent_bytes,
        }
    }

    /// 本地摘要。
    pub(crate) fn summary(&self) -> RecoverableSummary {
        RecoverableSummary {
            transfer_id: self.transfer_id(),
            direction: match self {
                Self::Incoming(_) => RecoveryDirection::Receive,
                Self::Outgoing(_) => RecoveryDirection::Send,
            },
            byte_len: self.offer().byte_len,
            transferred_bytes: self.transferred_bytes(),
            digest: self.offer().digest,
            mount_id: self.mount_id(),
        }
    }
}

/// 有界恢复记录表。
#[derive(Default)]
pub(crate) struct RecoveryStore {
    entries: BTreeMap<Uuid, Recoverable>,
}

impl RecoveryStore {
    /// 记录数量。
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// 接收暂存累计字节数；发送记录没有本地暂存，不计入。
    pub(crate) fn incoming_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter_map(|entry| match entry {
                Recoverable::Incoming(record) => Some(record.received),
                Recoverable::Outgoing(_) => None,
            })
            .fold(0u64, u64::saturating_add)
    }

    /// 按 UUID 读取。
    pub(crate) fn get(&self, transfer_id: Uuid) -> Option<&Recoverable> {
        self.entries.get(&transfer_id)
    }

    /// 移除并返回记录。
    pub(crate) fn remove(&mut self, transfer_id: &Uuid) -> Option<Recoverable> {
        self.entries.remove(transfer_id)
    }

    /// 插入记录；调用方负责配额检查与 UUID 冲突检查。
    pub(crate) fn insert(&mut self, transfer_id: Uuid, record: Recoverable) {
        self.entries.insert(transfer_id, record);
    }

    /// 遍历匹配认证事实的记录摘要。
    pub(crate) fn summaries_for(&self, identity: RecoveryIdentity) -> Vec<RecoverableSummary> {
        let mut summaries: Vec<RecoverableSummary> = self
            .entries
            .values()
            .filter(|entry| entry.identity() == identity)
            .map(Recoverable::summary)
            .collect();
        summaries.sort_by_key(|summary| summary.transfer_id);
        summaries
    }

    /// 遍历全部记录，供撤销与退出清理。
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&Uuid, &Recoverable)> {
        self.entries.iter()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 恢复记录摘要不含路径/文件名，只保留 UUID、方向、大小、摘要与挂载。
    #[test]
    fn summary_is_path_free() {
        let summary = RecoverableSummary {
            transfer_id: Uuid::from_u128(1),
            direction: RecoveryDirection::Receive,
            byte_len: 10,
            transferred_bytes: 4,
            digest: Digest::of_bytes(b"1234567890"),
            mount_id: MountId::try_from(Uuid::from_u128(2)).expect("mount id"),
        };
        let debug = format!("{summary:?}");
        assert!(debug.contains("transfer_id"));
        assert!(!debug.contains('/'));
    }
}
