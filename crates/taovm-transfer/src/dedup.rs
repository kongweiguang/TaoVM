// @author kongweiguang
//! 有界内容 ID 去重账本。
//!
//! 账本只拦截“同一 content_id 被重复投递”，不按摘要保留历史。原因是用户
//! 合法地再次复制同一段文本（A→B→A）不能被误判为回环；回环抑制改为会话级
//! “最近一次应用摘要”的即时检查。账本必须有界，不能让长会话无限增长。

use std::collections::{HashSet, VecDeque};

use uuid::Uuid;

/// 一条已处理的内容记录。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SeenContent {
    pub(crate) content_id: Uuid,
}

/// 固定容量的 FIFO 去重账本。
pub(crate) struct DedupLedger {
    capacity: usize,
    order: VecDeque<Uuid>,
    set: HashSet<Uuid>,
}

impl DedupLedger {
    /// 创建至少保留一条记录的账本。
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    /// 是否已处理过该内容 UUID。
    pub(crate) fn contains_content(&self, content_id: Uuid) -> bool {
        self.set.contains(&content_id)
    }

    /// 记录一个内容 UUID；重复键不会重复入队。
    pub(crate) fn record(&mut self, entry: SeenContent) {
        if !self.set.insert(entry.content_id) {
            return;
        }
        self.order.push_back(entry.content_id);
        if self.order.len() > self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.set.remove(&evicted);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// 超过容量后最旧记录被淘汰，账本不会无限增长。
    #[test]
    fn eviction_keeps_ledger_bounded() {
        let mut ledger = DedupLedger::new(2);
        for id in 1..=3 {
            ledger.record(SeenContent {
                content_id: Uuid::from_u128(id),
            });
        }
        assert!(!ledger.contains_content(Uuid::from_u128(1)));
        assert!(ledger.contains_content(Uuid::from_u128(3)));
    }

    /// 相同 UUID 重复记录只保留一次，用于拦截帧重放。
    #[test]
    fn duplicate_id_is_recorded_once() {
        let mut ledger = DedupLedger::new(4);
        let id = Uuid::from_u128(7);
        ledger.record(SeenContent { content_id: id });
        ledger.record(SeenContent { content_id: id });
        assert!(ledger.contains_content(id));
        assert_eq!(ledger.order.len(), 1);
    }
}
