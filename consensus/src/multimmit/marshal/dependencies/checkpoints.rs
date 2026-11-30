//! Incremental producer reports projected from authenticated lane bodies.
use super::{MAX_ORDERING_BLOCKS, OrderingContext};
use crate::multimmit::types::{BlockRef, ChainId};
use commonware_codec::{Decode as _, RangeCfg, Read};
use commonware_cryptography::Digest;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum newly completed block references in a single producer body.
pub const MAX_CHECKPOINTS: usize = 32;

/// Maximum newly observed dependency pairs in a single producer body.
pub const MAX_DEPENDENCY_EDGES: usize = 32;

/// Canonical output index, newly completed blocks in execution order and sorted directed edges.
pub type CheckpointReport<D> = (u64, Vec<BlockRef<D>>, Vec<(BlockRef<D>, BlockRef<D>)>);

/// Codec bounds for the report carried by one producer body.
pub fn checkpoint_codec<D: Digest>() -> <CheckpointReport<D> as Read>::Cfg {
    (
        (),
        (RangeCfg::new(..=MAX_CHECKPOINTS), ()),
        (RangeCfg::new(..=MAX_DEPENDENCY_EDGES), ((), ())),
    )
}

/// Reads each producer's increments in increasing body height, keeping its first completion of
/// each in-cut block and one copy of each in-cut edge. Only bodies in this cut supply evidence.
pub(super) fn reports<D: Digest>(
    context: &OrderingContext<D>,
    indices: &BTreeMap<BlockRef<D>, usize>,
    readiness: &mut [usize],
    mut visit: impl FnMut(ChainId, CheckpointReport<D>),
) {
    let Some(base) = context.base().and_then(|tips| {
        tips.iter()
            .try_fold(0u64, |n, block| n.checked_add(block.height().get()))
    }) else {
        return;
    };
    for prefix in context.prefixes() {
        let Some(first) = prefix.first() else {
            continue;
        };
        let mut trace = Vec::new();
        let mut seen = BTreeSet::new();
        let mut ready = BTreeSet::new();
        let mut edges = BTreeSet::new();
        for block in prefix {
            let Some(bytes) = context.data(block) else {
                continue;
            };
            let Ok((anchor, completed, conflicts)) =
                CheckpointReport::<D>::decode_cfg(bytes.clone(), &checkpoint_codec::<D>())
            else {
                continue;
            };
            if !(base.saturating_sub(MAX_ORDERING_BLOCKS as u64)..=base).contains(&anchor)
                || completed.iter().collect::<BTreeSet<_>>().len() != completed.len()
                || conflicts.iter().any(|(a, b)| a == b)
                || !conflicts.windows(2).all(|p| p[0] < p[1])
            {
                continue;
            }
            // A prior observation can predict a locally reusable draft without attesting
            // to this base's conflicts or relative order. Count one producer per block.
            ready.extend(completed.iter().filter_map(|b| indices.get(b).copied()));
            if anchor != base {
                continue;
            }
            trace.extend(
                completed
                    .into_iter()
                    .filter(|b| indices.contains_key(b) && seen.insert(*b)),
            );
            edges.extend(
                conflicts
                    .into_iter()
                    .filter(|(a, b)| indices.contains_key(a) && indices.contains_key(b)),
            );
        }
        for block in ready {
            readiness[block] += 1;
        }
        if !trace.is_empty() || !edges.is_empty() {
            visit(first.chain(), (base, trace, edges.into_iter().collect()));
        }
    }
}
