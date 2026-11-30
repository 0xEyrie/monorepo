use super::*;
use crate::types::{Epoch, Height};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::sha256::Digest as Sha256Digest;

type Ref = BlockRef<Sha256Digest>;

fn block(chain: u32, height: u64) -> Ref {
    BlockRef::new(
        ChainId::new(chain),
        Height::new(height),
        Sha256Digest::from([chain as u8; 32]),
    )
}

fn input(
    blocks: &[Ref],
    reports: &[(Ref, CheckpointReport<Sha256Digest>)],
) -> OrderingContext<Sha256Digest> {
    let grouped = OrderingContext::speculative(blocks.to_vec(), None::<[u8; 0]>);
    let tips = grouped
        .prefixes()
        .iter()
        .map(|lane| block(lane[0].chain().get(), 0))
        .collect();
    OrderingContext::new(
        Epoch::zero(),
        Sha256Digest::from([0; 32]),
        tips,
        grouped.prefixes().to_vec(),
    )
    .with_data(
        reports
            .iter()
            .map(|(body, row)| (*body, row.encode()))
            .collect(),
    )
}

fn policy() -> SccOrdering {
    SccOrdering::new(NonZeroUsize::new(3).unwrap())
}

#[test]
fn interleaved_independent_completions_choose_only_the_cyclic_component_prefix() {
    let (x, a, b, p, q, r) = (
        block(0, 1),
        block(1, 1),
        block(2, 1),
        block(3, 1),
        block(4, 1),
        block(5, 1),
    );
    let reports = [
        (p, (0, vec![b, x, a], vec![(a, b), (b, a)])),
        (q, (0, vec![x, b, a], vec![])),
        (r, (0, vec![b, a, x], vec![])),
    ];
    let ctx = input(&[a, b, x, p, q, r], &reports);
    let plan = policy().plan(&ctx);
    assert_eq!(plan.order(), &[x, b, a, p, q, r]);
    assert_eq!(plan.components()[1].members(), &[a, b]);
    assert_eq!(plan.components()[1].order(), &[b, a]);
    assert!(plan.edges().is_empty());
    assert_eq!(plan.supported_prefix(), 2);
    let no_cycle = input(&[a, b, x, p, q, r], &reports[1..]);
    let plan = policy().plan(&no_cycle);
    assert_eq!(plan.supported_prefix(), 0);
    assert!(plan.edges().is_empty());
    assert_eq!(plan.order(), &[x, a, b, p, q, r]);
}

#[test]
fn incremental_rows_count_each_producer_once_and_never_join_bases() {
    let (a, b, p, p2, p3, q, r) = (
        block(0, 1),
        block(1, 1),
        block(2, 1),
        block(2, 2),
        block(2, 3),
        block(3, 1),
        block(4, 1),
    );
    let blocks = [a, b, p, p2, p3, q, r];
    let cycle = vec![(a, b), (b, a)];
    for (name, second_base, third_base, want) in [
        ("enough distinct", 0, 0, 2),
        ("stale", 0, 9, 0),
        ("only one producer", 9, 9, 0),
    ] {
        let reports = [
            (p, (0, vec![b], cycle.clone())),
            (p2, (0, vec![b], cycle.clone())),
            (p3, (0, vec![a], vec![])),
            (q, (second_base, vec![b, a], vec![])),
            (r, (third_base, vec![b, a], vec![])),
            (block(20, 1), (0, vec![b, a], cycle.clone())),
        ];
        let ctx = input(&blocks, &reports);
        let mut producer_rows = Vec::new();
        let plan = policy().plan_with_reports(&ctx, |producer, report| {
            producer_rows.push((producer, report.clone()))
        });
        assert_eq!(plan.supported_prefix(), want, "{name}");
        assert_eq!(
            plan.components()[0].order(),
            if want == 0 { [a, b] } else { [b, a] },
            "{name}"
        );
        assert_eq!(
            producer_rows[0],
            (p.chain(), (0, vec![b, a], cycle.clone()))
        );
        assert_eq!(
            producer_rows.len(),
            1 + usize::from(second_base == 0) + usize::from(third_base == 0),
            "{name}"
        );
    }
}

#[test]
fn incomplete_lane_precedence_limits_supported_prefix_inside_a_cycle() {
    let (a, a2, b, p, q, r) = (
        block(0, 1),
        block(0, 2),
        block(1, 1),
        block(2, 1),
        block(3, 1),
        block(4, 1),
    );
    let outside = block(23, 1);
    let reports = [
        (p, (0, vec![b, outside, a2, a], vec![(a2, b), (b, a)])),
        (q, (0, vec![b, a2, a], vec![])),
        (r, (0, vec![b, a2, a], vec![])),
    ];
    let ctx = input(&[a, a2, b, p, q, r], &reports);
    let plan = policy().plan(&ctx);
    assert_eq!(plan.components()[0].members(), &[a, b, a2]);
    assert_eq!(plan.components()[0].order(), &[b, a, a2]);
    assert_eq!(plan.supported_prefix(), 1);
    assert!(ctx.is_valid_order(plan.order()));
}

#[test]
fn bounded_body_decoding_rejects_malformed_rows_and_foreign_edges() {
    let (a, b) = (block(0, 1), block(1, 1));
    let outside = block(5, 1);
    let carrier = block(7, 1);
    for (name, row) in [
        ("empty", (0, vec![], vec![])),
        ("self edge", (0, vec![], vec![(b, b), (b, a)])),
        ("duplicate blocks", (0, vec![b, b], vec![(b, a)])),
        ("duplicate edges", (0, vec![], vec![(b, a), (b, a)])),
        ("out of cut", (0, vec![outside], vec![(outside, a)])),
        ("stale base", (1, vec![b], vec![(b, a)])),
        (
            "oversize trace",
            (
                0,
                (0..=MAX_CHECKPOINTS as u32).map(|i| block(i, 1)).collect(),
                vec![(b, a)],
            ),
        ),
        (
            "oversize edges",
            (
                0,
                vec![],
                (0..=MAX_DEPENDENCY_EDGES as u32)
                    .map(|i| (b, block(32 + i, 1)))
                    .collect(),
            ),
        ),
    ] {
        let plan = policy().plan(&input(&[a, b, carrier], &[(carrier, row)]));
        assert!(plan.edges().is_empty(), "{name}");
        assert_eq!(plan.order(), &[a, b, carrier], "{name}");
    }
    let malformed =
        input(&[a, b, carrier], &[]).with_data([(carrier, Bytes::from_static(b"broken"))].into());
    assert!(policy().plan(&malformed).edges().is_empty());
    let edge_only = input(&[a, b, carrier], &[(carrier, (0, vec![], vec![(b, a)]))]);
    assert_eq!(policy().plan(&edge_only).order(), &[b, a, carrier]);
}

#[test]
fn old_completions_expire_at_the_planning_bound() {
    let tip = MAX_ORDERING_BLOCKS as u64 + 2;
    let a = block(0, tip + 1);
    let b = block(1, 1);
    let plan = |anchor| {
        let row: CheckpointReport<Sha256Digest> = (anchor, vec![a], vec![]);
        let ctx = OrderingContext::new(
            Epoch::zero(),
            Sha256Digest::from([0; 32]),
            vec![block(0, tip), block(1, 0)],
            vec![vec![a], vec![b]],
        )
        .with_data([(b, row.encode())].into());
        policy().plan(&ctx)
    };
    assert_eq!(plan(2).order(), &[a, b]);
    assert_eq!(plan(1).order(), &[b, a]);
}

#[test]
fn empty_and_oversize_cuts_bound_graph_work() {
    assert!(policy().plan(&input(&[], &[])).components().is_empty());
    let blocks: Vec<_> = (1..=MAX_ORDERING_BLOCKS + 1)
        .map(|i| block(0, i as u64))
        .collect();
    let ctx = input(
        &blocks,
        &[(blocks[0], (0, vec![], vec![(blocks[1], blocks[0])]))],
    );
    let plan = policy().plan_with_reports(&ctx, |_, _| panic!("oversize input opened rows"));
    assert_eq!(plan.order(), blocks);
    assert_eq!(plan.edges().len(), MAX_ORDERING_BLOCKS);
}

#[test]
fn repeated_edge_reports_from_one_lane_cannot_outvote_distinct_lanes() {
    let (a, b, p, p2, q, r) = (
        block(0, 1),
        block(1, 1),
        block(2, 1),
        block(2, 2),
        block(3, 1),
        block(4, 1),
    );
    for (extra, want) in [(p2, [a, b]), (r, [b, a])] {
        let reports = [
            (p, (0, vec![], vec![(b, a)])),
            (q, (0, vec![], vec![(a, b)])),
            (extra, (0, vec![], vec![(b, a)])),
        ];
        let plan = policy().plan(&input(&[a, b, p, p2, q, r], &reports));
        assert_eq!(plan.components()[0].order(), &want);
        assert_eq!(plan.supported_prefix(), 0);
    }
}

#[test]
fn ready_components_prefer_distinct_reporters_without_using_stale_edges_or_votes() {
    let (a, b, c, p, q) = (
        block(0, 2),
        block(1, 2),
        block(2, 2),
        block(3, 2),
        block(4, 2),
    );
    let p2 = block(3, 3);
    let base = 5;
    let plan = |first, second, third| {
        let context = input(&[a, b, c, p, p2, q], &[]);
        policy().plan(
            &OrderingContext::new(
                Epoch::zero(),
                Sha256Digest::from([0; 32]),
                (0..base as u32).map(|lane| block(lane, 1)).collect(),
                context.prefixes().to_vec(),
            )
            .with_data(
                [(p, first), (p2, second), (q, third)]
                    .into_iter()
                    .map(|(carrier, row): (Ref, CheckpointReport<Sha256Digest>)| {
                        (carrier, row.encode())
                    })
                    .collect(),
            ),
        )
    };
    let older = (base - 1, vec![c], vec![(a, c), (c, a)]);
    let empty = (base, vec![], vec![]);
    let one = plan(older.clone(), older.clone(), (base + 1, vec![b], vec![]));
    assert_eq!(&one.order()[..3], &[c, a, b]);
    assert!(one.edges().len() == 1 && one.components().len() == 6);
    assert_eq!(one.supported_prefix(), 0);
    let tie = plan(older.clone(), older, (base, vec![b], vec![]));
    assert_eq!(
        &tie.order()[..3],
        &[b, c, a],
        "deduplicate across increments from one lane"
    );
    let hard = plan(
        (base, vec![c], vec![(a, c)]),
        empty,
        (base - 1, vec![c], vec![]),
    );
    assert_eq!(
        &hard.order()[..3],
        &[a, c, b],
        "readiness cannot bypass a component edge"
    );
}

#[test]
fn all_three_block_graphs_match_a_reachability_oracle() {
    let blocks = [block(0, 1), block(1, 1), block(2, 1)];
    let directions = [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)];
    for mask in 0..64 {
        let mut edges = Vec::new();
        let mut reachable = [[false; 3]; 3];
        for (bit, &(a, b)) in directions.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                edges.push((blocks[a], blocks[b]));
                reachable[a][b] = true;
            }
        }
        for (i, row) in reachable.iter_mut().enumerate() {
            row[i] = true;
        }
        for k in 0..3 {
            for a in 0..3 {
                for b in 0..3 {
                    reachable[a][b] |= reachable[a][k] && reachable[k][b];
                }
            }
        }
        let carrier = block(3, 1);
        let reports = [(carrier, (0, vec![], edges))];
        let ctx = input(&[blocks[0], blocks[1], blocks[2], carrier], &reports);
        let plan = policy().plan(&ctx);
        let owner = blocks.map(|b| {
            plan.components()
                .iter()
                .position(|c| c.members().contains(&b))
                .unwrap()
        });
        let output = blocks.map(|b| plan.order().iter().position(|block| *block == b).unwrap());
        for a in 0..3 {
            for b in 0..3 {
                assert_eq!(
                    owner[a] == owner[b],
                    reachable[a][b] && reachable[b][a],
                    "mask {mask}"
                );
                if reachable[a][b] && !reachable[b][a] {
                    assert!(output[a] < output[b], "mask {mask}");
                }
            }
        }
        assert!(ctx.is_valid_order(plan.order()));
        assert_eq!(
            plan,
            policy().plan(&input(
                &[carrier, blocks[2], blocks[0], blocks[1]],
                &reports
            ))
        );
    }
}

#[test]
fn later_valid_increments_can_extend_beyond_one_body_and_add_edges_only() {
    let a = block(0, 1);
    let producer = |height| block(200, height);
    let mut blocks = (1..=MAX_CHECKPOINTS as u32 + 1)
        .map(|lane| block(lane, 1))
        .collect::<Vec<_>>();
    let trace = blocks.clone();
    blocks.extend([a, producer(1), producer(2), producer(3)]);
    let rows = [
        (producer(1), (0, trace[..MAX_CHECKPOINTS].to_vec(), vec![])),
        (producer(2), (0, trace[MAX_CHECKPOINTS..].to_vec(), vec![])),
        (producer(3), (0, vec![], vec![(trace[MAX_CHECKPOINTS], a)])),
    ];
    let mut seen = Vec::new();
    let plan = policy().plan_with_reports(&input(&blocks, &rows), |id, row| {
        seen.push((id, row.clone()))
    });
    assert_eq!(
        seen,
        [(
            producer(1).chain(),
            (0, trace.clone(), vec![(trace[MAX_CHECKPOINTS], a)])
        )]
    );
    assert_eq!(plan.supported_prefix(), 0);
    assert!(
        plan.order()
            .iter()
            .position(|&b| b == trace[MAX_CHECKPOINTS])
            .unwrap()
            < plan.order().iter().position(|&b| b == a).unwrap()
    );
}

#[test]
fn maximum_depth_cycle_preserves_all_lane_predecessors() {
    let carrier = block(1, 1);
    let lane = (1..MAX_ORDERING_BLOCKS)
        .map(|i| block(0, i as u64))
        .collect::<Vec<_>>();
    let mut blocks = lane.clone();
    blocks.push(carrier);
    let reports = [(carrier, (0, vec![], vec![(*lane.last().unwrap(), lane[0])]))];
    let ctx = input(&blocks, &reports);
    let plan = policy().plan(&ctx);
    assert_eq!(plan.components().len(), 2);
    assert_eq!(plan.components()[0].order(), lane);
    assert!(ctx.is_valid_order(plan.order()));
}

#[test]
fn shared_prefix_ranks_by_length_then_support_then_global_rank() {
    let required = NonZeroUsize::new(2).unwrap();
    for (name, mut traces, expected) in [
        (
            "length",
            vec![vec![0], vec![0], vec![0], vec![2, 1], vec![2, 1]],
            vec![2, 1],
        ),
        (
            "support",
            vec![vec![1], vec![1], vec![2], vec![2], vec![2]],
            vec![2],
        ),
        ("rank", vec![vec![2], vec![2], vec![1], vec![1]], vec![1]),
        (
            "different witnesses cannot be accumulated",
            vec![vec![0, 2], vec![0, 1], vec![2, 1]],
            vec![0],
        ),
    ] {
        assert_eq!(shared_prefix(&mut traces, required), expected, "{name}");
    }
}

#[cfg(feature = "arbitrary")]
mod conformance {
    use super::*;
    use commonware_codec::conformance::CodecConformance;
    commonware_conformance::conformance_tests! {
        CodecConformance<CheckpointReport<Sha256Digest>> => 128,
    }
}
