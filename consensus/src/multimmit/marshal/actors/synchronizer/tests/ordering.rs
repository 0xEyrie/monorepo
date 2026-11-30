//! Custom final-order validation, bounded contexts, and partial-history replay.

use super::*;
use crate::multimmit::marshal::{
    NoOrderingData, Ordering as FinalOrdering, OrderingContext, OrderingData,
};
use bytes::Bytes;

#[derive(Clone, Copy, Default)]
struct BodyDigestData {
    empty: bool,
}

impl OrderingData<TestBody> for BodyDigestData {
    fn extract(&self, body: &TestBody) -> Bytes {
        if self.empty {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(body.digest().as_ref())
        }
    }
}

struct DataOrder {
    expected: BTreeMap<BlockRef<Sha256Digest>, Bytes>,
    calls: Arc<AtomicUsize>,
}

impl FinalOrdering<Sha256Digest> for DataOrder {
    fn order(&self, context: &OrderingContext<Sha256Digest>) -> Vec<BlockRef<Sha256Digest>> {
        for reference in context.prefixes().iter().flatten() {
            assert_eq!(context.data(reference), self.expected.get(reference));
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        context.prefixes().iter().rev().flatten().copied().collect()
    }
}

#[rstest]
#[case::fresh(false, 0, None, false)]
#[case::different_fetch_timing(true, 0, Some(1), false)]
#[case::partial_replay(true, 1, Some(1), false)]
#[case::fully_published(true, 3, None, false)]
#[case::fixed_empty_report(false, 0, None, true)]
fn body_data_is_frozen_for_all_inputs_before_ordering(
    #[case] delayed: bool,
    #[case] published: usize,
    #[case] range_limit: Option<usize>,
    #[case] empty: bool,
) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(179, 2, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![
            branch(epoch, bases[0], 1, b"left fixed report"),
            branch(epoch, bases[1], 2, b"right fixed report"),
        ];
        let expected = [
            blocks[1][0].reference(),
            blocks[1][1].reference(),
            blocks[0][0].reference(),
        ];
        let extractor = BodyDigestData { empty };
        let reports = blocks
            .iter()
            .flatten()
            .map(|block| (block.reference(), extractor.extract(block.body())))
            .collect();
        let mut emitted = bases.clone();
        for reference in &expected[..published] {
            emitted[reference.chain().index()] = *reference;
        }
        let parent = digest(b"body data history", 0);
        let record =
            Arc::new(TipRecord::at_tips(parent, vec![tip(&blocks[0]), tip(&blocks[1])]).unwrap());
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases, emitted),
            blocks,
            committee.codec(),
            1,
        )
        .await;
        actor.fetcher.fetch_delay_by_height = delayed;
        actor.fetcher.range_limit = range_limit;
        let calls = Arc::new(AtomicUsize::new(0));
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            DataOrder {
                expected: reports,
                calls: Arc::clone(&calls),
            },
            (),
        ));
        actor.ordering_data = crate::multimmit::marshal::ordering::data(extractor);
        commit_opening(
            &mut actor,
            HistoryLink {
                commitment: record.commitment::<Sha256>(),
                record,
            },
        )
        .await;
        assert_eq!(actor.catalog.outputs, expected[published..]);
        assert_eq!(actor.catalog.block_calls.load(Ordering::Relaxed), 0);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(actor.fetcher.block_calls.load(Ordering::Relaxed), 3);
    });
}

#[rstest]
#[case::missing_body(true)]
#[case::oversized_extraction(false)]
fn invalid_input_cannot_run_ordering_with_partial_data(#[case] missing: bool) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(180, 1, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let parent = digest(b"missing body data", 0);
        let bases = vec![base(0, 0)];
        let blocks = vec![chain(epoch, bases[0], 1)];
        let record = Arc::new(TipRecord::at_tips(parent, vec![tip(&blocks[0])]).unwrap());
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases.clone(), bases),
            blocks.clone(),
            committee.codec(),
            1,
        )
        .await;
        actor
            .catalog
            .blocks
            .lock()
            .insert(blocks[0][0].reference(), Arc::clone(&blocks[0][0]));
        if missing {
            actor.fetcher.blocks = Arc::new(vec![Vec::new()]);
        }
        let calls = Arc::new(AtomicUsize::new(0));
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            DataOrder {
                expected: BTreeMap::new(),
                calls: Arc::clone(&calls),
            },
            (),
        ));
        struct OversizedData;
        impl OrderingData<TestBody> for OversizedData {
            fn extract(&self, _: &TestBody) -> Bytes {
                Bytes::from(vec![0; 1024])
            }
        }
        actor.ordering_data = if missing {
            crate::multimmit::marshal::ordering::data(BodyDigestData::default())
        } else {
            crate::multimmit::marshal::ordering::data(OversizedData)
        };
        let mut batch = PublicationBatch::new(1, 0);
        assert!(
            actor
                .open(
                    HistoryLink {
                        commitment: record.commitment::<Sha256>(),
                        record
                    },
                    &mut batch
                )
                .await
                .is_err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(actor.catalog.outputs.is_empty());
        assert!(batch.outputs.is_empty());
    });
}

#[test]
fn no_ordering_data_does_not_fetch_bodies_already_in_custody() {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(181, 1, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0)];
        let blocks = vec![chain(epoch, bases[0], 1)];
        let parent = digest(b"no body data", 0);
        let record = Arc::new(TipRecord::at_tips(parent, vec![tip(&blocks[0])]).unwrap());
        let reference = blocks[0][0].reference();
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases.clone(), bases),
            blocks.clone(),
            committee.codec(),
            1,
        )
        .await;
        actor
            .catalog
            .blocks
            .lock()
            .insert(reference, Arc::clone(&blocks[0][0]));
        actor.fetcher.blocks = Arc::new(vec![Vec::new()]);
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            DataOrder {
                expected: BTreeMap::new(),
                calls: Arc::new(AtomicUsize::new(0)),
            },
            (),
        ));
        actor.ordering_data = crate::multimmit::marshal::ordering::data(NoOrderingData);
        commit_opening(
            &mut actor,
            HistoryLink {
                commitment: record.commitment::<Sha256>(),
                record,
            },
        )
        .await;
        assert_eq!(actor.catalog.outputs, vec![reference]);
        assert_eq!(actor.catalog.block_calls.load(Ordering::Relaxed), 1);
        assert_eq!(actor.fetcher.block_calls.load(Ordering::Relaxed), 0);
    });
}

#[derive(Clone, Copy)]
enum Merge {
    ReverseLanes,
    LaneMajor,
    ChildFirst,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    epoch: Epoch,
    history: Sha256Digest,
    base: Vec<BlockRef<Sha256Digest>>,
    prefixes: Vec<Vec<BlockRef<Sha256Digest>>>,
}

struct Policy {
    merge: Merge,
    contexts: Arc<Mutex<Vec<Snapshot>>>,
}

impl FinalOrdering<Sha256Digest> for Policy {
    fn order(&self, context: &OrderingContext<Sha256Digest>) -> Vec<BlockRef<Sha256Digest>> {
        self.contexts.lock().push(Snapshot {
            epoch: context.epoch().expect("authenticated epoch"),
            history: context.history().expect("authenticated history"),
            base: context.base().expect("authenticated frontier").to_vec(),
            prefixes: context.prefixes().to_vec(),
        });
        match self.merge {
            Merge::ReverseLanes => context.prefixes().iter().rev().flatten().copied().collect(),
            Merge::LaneMajor => context.prefixes().iter().flatten().copied().collect(),
            Merge::ChildFirst => context.prefixes().iter().flatten().rev().copied().collect(),
        }
    }
}

struct Directed;

impl FinalOrdering<Sha256Digest, bool> for Directed {
    fn order(&self, context: &OrderingContext<Sha256Digest, bool>) -> Vec<BlockRef<Sha256Digest>> {
        if context.proposal_extension().copied().unwrap_or(false) {
            context.prefixes().iter().rev().flatten().copied().collect()
        } else {
            context.prefixes().iter().flatten().copied().collect()
        }
    }
}

#[rstest]
#[case::none(None, 0)]
#[case::lane_major(Some(false), 0)]
#[case::reverse_lanes(Some(true), 0)]
#[case::reverse_lanes_after_restart(Some(true), 1)]
fn typed_extensions_determine_the_same_order_after_restart(
    #[case] extension: Option<bool>,
    #[case] published: usize,
) {
    use commonware_codec::{Decode as _, Encode as _};
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(177, 2, PathLimits::new(2, 1).unwrap());
        let codec = committee.codec().with_proposal_extension_bound(16);
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![chain(epoch, bases[0], 1), chain(epoch, bases[1], 2)];
        let parent = digest(b"typed history", 0);
        let record = TipRecord::at_tips(parent, vec![tip(&blocks[0]), tip(&blocks[1])])
            .unwrap()
            .with_proposal_extension(extension.map(|value| Some(value).encode()), codec)
            .unwrap();
        let record = Arc::new(TipRecord::decode_cfg(record.encode(), &codec).unwrap());
        let expected = if extension == Some(true) {
            vec![
                blocks[1][0].reference(),
                blocks[1][1].reference(),
                blocks[0][0].reference(),
            ]
        } else {
            vec![
                blocks[0][0].reference(),
                blocks[1][0].reference(),
                blocks[1][1].reference(),
            ]
        };
        let mut emitted = bases.clone();
        for reference in &expected[..published] {
            emitted[reference.chain().index()] = *reference;
        }
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases, emitted),
            blocks,
            codec,
            1,
        )
        .await;
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(Directed, ()));
        commit_opening(
            &mut actor,
            HistoryLink {
                commitment: record.commitment::<Sha256>(),
                record,
            },
        )
        .await;
        assert_eq!(actor.catalog.outputs, expected[published..]);
    });
}

#[rstest]
#[case::missing_value(bytes::Bytes::from_static(&[1]))]
#[case::invalid_bool(bytes::Bytes::from_static(&[1, 2]))]
#[case::trailing_data(bytes::Bytes::from_static(&[1, 1, 0]))]
fn invalid_typed_extension_cannot_publish_outputs(#[case] extension: bytes::Bytes) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(178, 2, PathLimits::new(2, 1).unwrap());
        let codec = committee.codec().with_proposal_extension_bound(16);
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![chain(epoch, bases[0], 1), chain(epoch, bases[1], 1)];
        let parent = digest(b"invalid typed extension", 0);
        let record = Arc::new(
            TipRecord::at_tips(parent, vec![tip(&blocks[0]), tip(&blocks[1])])
                .unwrap()
                .with_proposal_extension(Some(extension), codec)
                .unwrap(),
        );
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases.clone(), bases),
            blocks,
            codec,
            1,
        )
        .await;
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(Directed, ()));
        let mut batch = PublicationBatch::new(1, 0);
        assert!(matches!(
            actor
                .open(
                    HistoryLink {
                        commitment: record.commitment::<Sha256>(),
                        record
                    },
                    &mut batch
                )
                .await,
            Err(Error::Extension(_))
        ));
        assert!(actor.catalog.outputs.is_empty());
        assert!(batch.outputs.is_empty());
    });
}

#[rstest]
#[case::fresh(0)]
#[case::partially_published(1)]
#[case::fully_published(3)]
fn receives_the_same_certified_prefixes_after_partial_publication(#[case] published: usize) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(170, 2, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![chain(epoch, bases[0], 1), chain(epoch, bases[1], 2)];
        let parent = digest(b"custom history", 0);
        // A2 is outside the certified prefix; B2 is in the extension region. Neither
        // creates a reserved cross-chain position in the custom policy's input.
        let record = Arc::new(
            TipRecord::new(
                parent,
                vec![tip(&blocks[0]), tip(&blocks[1])],
                vec![Height::new(2), Height::new(1)],
            )
            .unwrap(),
        );
        let commitment = record.commitment::<Sha256>();
        let expected = [
            blocks[1][0].reference(),
            blocks[1][1].reference(),
            blocks[0][0].reference(),
        ];
        let mut emitted = bases.clone();
        for reference in &expected[..published] {
            emitted[reference.chain().index()] = *reference;
        }
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases.clone(), emitted),
            blocks.clone(),
            committee.codec(),
            1,
        )
        .await;
        let contexts = Arc::new(Mutex::new(Vec::new()));
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            Policy {
                merge: Merge::ReverseLanes,
                contexts: Arc::clone(&contexts),
            },
            (),
        ));
        commit_opening(&mut actor, HistoryLink { commitment, record }).await;
        assert_eq!(actor.catalog.outputs, expected[published..]);
        assert_eq!(actor.catalog.checkpoint.committed(), OutputIndex::new(3));
        assert_eq!(
            *contexts.lock(),
            vec![Snapshot {
                epoch,
                history: commitment,
                base: bases,
                prefixes: blocks
                    .iter()
                    .map(|lane| lane.iter().map(|block| block.reference()).collect())
                    .collect(),
            }]
        );
    });
}

#[rstest]
#[case::child_first(Merge::ChildFirst, false, false)]
#[case::changed_published_prefix(Merge::LaneMajor, true, false)]
#[case::body_data_child_first(Merge::ChildFirst, false, true)]
#[case::body_data_changed_published_prefix(Merge::LaneMajor, true, true)]
fn invalid_order_cannot_publish_any_new_output(
    #[case] merge: Merge,
    #[case] partial: bool,
    #[case] data: bool,
) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(171, 2, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![chain(epoch, bases[0], 1), chain(epoch, bases[1], 2)];
        let parent = digest(b"invalid custom history", 0);
        let record =
            Arc::new(TipRecord::at_tips(parent, vec![tip(&blocks[0]), tip(&blocks[1])]).unwrap());
        let commitment = record.commitment::<Sha256>();
        let emitted = if partial {
            vec![bases[0], blocks[1][0].reference()]
        } else {
            bases.clone()
        };
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases, emitted.clone()),
            blocks,
            committee.codec(),
            1,
        )
        .await;
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            Policy {
                merge,
                contexts: Arc::default(),
            },
            (),
        ));
        if data {
            actor.ordering_data =
                crate::multimmit::marshal::ordering::data(BodyDigestData::default());
        }
        let mut batch = PublicationBatch::new(1, 0);
        assert!(
            actor
                .open(HistoryLink { commitment, record }, &mut batch)
                .await
                .is_err()
        );
        assert!(actor.catalog.outputs.is_empty());
        assert!(batch.outputs.is_empty());
        assert_eq!(actor.state.emitted(), emitted);
    });
}

#[rstest]
#[case::matching_snapshot(Merge::LaneMajor, true)]
#[case::incompatible_snapshot(Merge::ReverseLanes, false)]
fn floor_resume_checks_the_snapshot_prefix_when_ordering_outputs(
    #[case] merge: Merge,
    #[case] compatible: bool,
) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(176, 2, PathLimits::new(2, 1).unwrap());
        let genesis = committee.config.genesis();
        let epoch = genesis.epoch();
        let bases = genesis.tips().to_vec();
        let blocks = vec![chain(epoch, bases[0], 1), chain(epoch, bases[1], 2)];
        let floor_history = genesis_record(&committee);
        let emitted = vec![blocks[0][0].reference(), blocks[1][0].reference()];
        let proof = super::floor::anchored_lqc(
            &committee,
            1,
            floor_history.commitment::<Sha256>(),
            emitted.clone(),
            vec![Vec::new(), Vec::new()],
        );
        let current = checkpoint(
            epoch,
            genesis_history::<Sha256>(genesis),
            bases.clone(),
            bases,
        );
        let mut actor = actor(&context, current, blocks.clone(), committee.codec(), 1).await;
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            Policy {
                merge,
                contexts: Arc::default(),
            },
            (),
        ));
        actor
            .install_floor(Floor::new(
                proof,
                Arc::clone(&floor_history),
                emitted.clone(),
            ))
            .await
            .unwrap();
        let record = Arc::new(
            TipRecord::new(
                floor_history.commitment::<Sha256>(),
                vec![tip(&blocks[0]), tip(&blocks[1])],
                vec![Height::new(1), Height::new(1)],
            )
            .unwrap(),
        );
        let commitment = record.commitment::<Sha256>();
        let mut batch = PublicationBatch::new(1, 0);
        let result = actor
            .open(HistoryLink { commitment, record }, &mut batch)
            .await;
        if compatible {
            result.unwrap();
            actor.commit_pending(&mut batch).await.unwrap();
            actor.finish_commits().await.unwrap();
            assert_eq!(actor.catalog.outputs, vec![blocks[1][1].reference()]);
            assert_eq!(actor.catalog.checkpoint.committed(), OutputIndex::new(3));
        } else {
            assert!(matches!(
                result,
                Err(Error::Invalid("ordering policy changed a published prefix"))
            ));
            assert!(actor.catalog.outputs.is_empty());
            assert!(batch.outputs.is_empty());
            assert_eq!(actor.state.emitted(), emitted);
            assert_eq!(actor.catalog.checkpoint.committed(), OutputIndex::new(2));
        }
    });
}

#[rstest]
#[case::small_batches(17, false)]
#[case::larger_batches(31, false)]
#[case::partial_second_context_small_batches(17, true)]
#[case::partial_second_context_larger_batches(31, true)]
fn ordering_contexts_are_bounded_independently_of_storage_batches(
    #[case] batch_size: usize,
    #[case] partial: bool,
) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(172, 2, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 0), base(1, 0)];
        let blocks = vec![chain(epoch, bases[0], 513), chain(epoch, bases[1], 513)];
        let parent = digest(b"bounded custom history", 0);
        let record =
            Arc::new(TipRecord::at_tips(parent, vec![tip(&blocks[0]), tip(&blocks[1])]).unwrap());
        let commitment = record.commitment::<Sha256>();
        let emitted = if partial {
            vec![blocks[0][511].reference(), blocks[1][512].reference()]
        } else {
            bases.clone()
        };
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases.clone(), emitted),
            blocks.clone(),
            committee.codec(),
            batch_size,
        )
        .await;
        let contexts = Arc::new(Mutex::new(Vec::new()));
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            Policy {
                merge: Merge::ReverseLanes,
                contexts: Arc::clone(&contexts),
            },
            (),
        ));
        commit_opening(&mut actor, HistoryLink { commitment, record }).await;
        let contexts = contexts.lock();
        assert_eq!(
            contexts
                .iter()
                .map(|context| context.prefixes.iter().map(Vec::len).sum::<usize>())
                .collect::<Vec<_>>(),
            vec![1024, 2]
        );
        assert_eq!(
            contexts[1]
                .base
                .iter()
                .map(|reference| reference.height().get())
                .collect::<Vec<_>>(),
            vec![512, 512]
        );
        let expected = blocks[1][..512]
            .iter()
            .chain(&blocks[0][..512])
            .chain(&blocks[1][512..])
            .chain(&blocks[0][512..])
            .map(|block| block.reference())
            .collect::<Vec<_>>();
        let published = if partial { 1025 } else { 0 };
        assert_eq!(actor.catalog.outputs, expected[published..]);
        assert_eq!(
            actor.fetcher.block_calls.load(Ordering::Relaxed),
            if partial { 1 } else { 1026 }
        );
        assert!(
            actor
                .catalog
                .batches
                .iter()
                .all(|count| *count <= batch_size)
        );
    });
}

struct WholeRangeRank(Arc<AtomicUsize>);

impl FinalOrdering<Sha256Digest> for WholeRangeRank {
    const WHOLE_RANGE: bool = true;

    fn order(&self, context: &OrderingContext<Sha256Digest>) -> Vec<BlockRef<Sha256Digest>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        let mut blocks = context
            .prefixes()
            .iter()
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        blocks.sort_by_key(|reference| (reference.height(), reference.chain(), reference.digest()));
        blocks
    }
}

#[rstest]
#[case::fresh(17, 0, false, 513, 513, 0)]
#[case::partial_replay(31, 512, false, 513, 513, 0)]
#[case::one_unpublished_block(17, 1_025, false, 513, 513, 0)]
#[case::changed_published_prefix(17, 0, true, 513, 513, 0)]
#[case::exact_cap(17, 0, false, 512, 512, 1)]
#[case::below_cap(31, 0, false, 511, 512, 1)]
fn whole_range_planning_cap_preserves_one_global_order(
    #[case] batch_size: usize,
    #[case] published: usize,
    #[case] invalid_prefix: bool,
    #[case] left_count: usize,
    #[case] right_count: usize,
    #[case] expected_calls: usize,
) {
    deterministic::Runner::default().start(|context| async move {
        let committee = committee(760, 2, PathLimits::new(2, 1).unwrap());
        let epoch = committee.config.epoch();
        let bases = vec![base(0, 1_000), base(1, 0)];
        let blocks = vec![
            chain(epoch, bases[0], left_count),
            chain(epoch, bases[1], right_count),
        ];
        let parent = digest(b"whole range history", 0);
        let record = Arc::new(
            TipRecord::new(
                parent,
                vec![tip(&blocks[0]), tip(&blocks[1])],
                vec![Height::new(1_000 + left_count as u64), Height::zero()],
            )
            .unwrap(),
        );
        let expected = blocks[1]
            .iter()
            .chain(&blocks[0])
            .map(|block| block.reference())
            .collect::<Vec<_>>();
        let mut emitted = bases.clone();
        for reference in &expected[..published] {
            emitted[reference.chain().index()] = *reference;
        }
        if invalid_prefix {
            emitted[0] = blocks[0][0].reference();
        }
        let mut actor = actor(
            &context,
            checkpoint(epoch, parent, bases, emitted),
            blocks,
            committee.codec(),
            batch_size,
        )
        .await;
        let calls = Arc::new(AtomicUsize::new(0));
        actor.ordering = Some(crate::multimmit::marshal::ordering::policy(
            WholeRangeRank(Arc::clone(&calls)),
            (),
        ));
        let commitment = record.commitment::<Sha256>();
        if invalid_prefix {
            let mut batch = PublicationBatch::new(actor.bounds.max_commit_outputs, 1);
            assert!(matches!(
                actor
                    .open(HistoryLink { commitment, record }, &mut batch)
                    .await,
                Err(Error::Invalid("ordering policy changed a published prefix"))
            ));
            assert!(actor.catalog.outputs.is_empty());
            assert!(batch.outputs.is_empty());
            assert_eq!(calls.load(Ordering::Relaxed), 0);
            return;
        }
        commit_opening(&mut actor, HistoryLink { commitment, record }).await;
        assert_eq!(actor.catalog.outputs, expected[published..]);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            expected_calls,
            "whole range must be planned once within the cap and serialized above it"
        );
    });
}
