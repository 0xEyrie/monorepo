//! Deterministic component planning from observed dependencies bound to committed producer bodies.
//! Ready components may speculate concurrently. The application must validate a cached draft
//! against its actual canonical predecessor before applying it.

mod checkpoints;
use super::ordering::{MAX_ORDERING_BLOCKS, Ordering, OrderingContext};
use crate::multimmit::types::{BlockRef, ChainId};
pub use checkpoints::{CheckpointReport, MAX_CHECKPOINTS, MAX_DEPENDENCY_EDGES, checkpoint_codec};
use commonware_cryptography::Digest;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
};

/// One strongly connected component with a deterministic, lane-preserving internal sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionComponent<D: Digest> {
    members: Vec<BlockRef<D>>,
    order: Vec<BlockRef<D>>,
}

impl<D: Digest> ExecutionComponent<D> {
    /// Returns members in global `(height, chain, digest)` rank order.
    pub fn members(&self) -> &[BlockRef<D>] {
        &self.members
    }

    /// Returns the component's serial execution sequence.
    pub fn order(&self) -> &[BlockRef<D>] {
        &self.order
    }
}

/// A component DAG and one canonical total execution order of the same blocks.
///
/// Component IDs are indices in `components`, sorted by each component's smallest member rank.
/// An edge requires the entire source component to finish before the destination starts. Within
/// each component, follow its serial sequence. Independent ready components may speculate
/// concurrently. Canonical application validates all reused execution results.
/// Complete preceding canonical history ranges before scheduling this range. The DAG contains
/// no blocks or dependencies from other contexts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPlan<D: Digest> {
    components: Vec<ExecutionComponent<D>>,
    edges: Vec<(usize, usize)>,
    order: Vec<BlockRef<D>>,
    supported_prefix: usize,
}

impl<D: Digest> ExecutionPlan<D> {
    /// Returns components in canonical ID order.
    pub fn components(&self) -> &[ExecutionComponent<D>] {
        &self.components
    }

    /// Returns deduplicated component edges in ascending `(source, destination)` order.
    pub fn edges(&self) -> &[(usize, usize)] {
        &self.edges
    }

    /// Sum of the lengths of the threshold-supported prefixes chosen within cyclic components.
    pub const fn supported_prefix(&self) -> usize {
        self.supported_prefix
    }

    /// Returns the canonical total order used by Marshal's existing delivery path.
    pub fn order(&self) -> &[BlockRef<D>] {
        &self.order
    }
}

/// Condenses hard lane precedences and observed conflicts, then orders each cyclic component.
/// The same threshold of distinct producer traces at the cut base must support a cyclic prefix.
/// Among ready components, the most distinct producers reporting the first block complete wins,
/// with component rank breaking ties. Completion hints up to one planning range behind the base
/// may affect this choice. Canonical execution validates every reused draft.
pub struct SccOrdering {
    required: NonZeroUsize,
}

impl SccOrdering {
    /// Sets the number of distinct authenticated lane producers required to prefer a prefix.
    pub const fn new(required: NonZeroUsize) -> Self {
        Self { required }
    }

    /// Plans a complete history cut. Oversize contexts receive a serial global-rank plan.
    pub fn plan<D: Digest>(&self, context: &OrderingContext<D>) -> ExecutionPlan<D> {
        self.plan_with_reports(context, |_, _| {})
    }

    /// Plans the cut and visits each producer with eligible in-cut evidence exactly once.
    /// The callback sees its deduplicated increments in authenticated body order.
    pub fn plan_with_reports<D: Digest>(
        &self,
        context: &OrderingContext<D>,
        mut on_report: impl FnMut(ChainId, &CheckpointReport<D>),
    ) -> ExecutionPlan<D> {
        let mut blocks: Vec<_> = context.prefixes().iter().flatten().copied().collect();
        blocks.sort_by_key(|block| (block.height(), block.chain(), block.digest()));
        let n = blocks.len();
        if n > MAX_ORDERING_BLOCKS {
            return serial(blocks);
        }
        let indices: BTreeMap<_, _> = blocks
            .iter()
            .enumerate()
            .map(|(i, block)| (*block, i))
            .collect();
        let mut predecessor = vec![None; n];
        for prefix in context.prefixes() {
            for pair in prefix.windows(2) {
                predecessor[indices[&pair[1]]] = Some(indices[&pair[0]]);
            }
        }
        let mut weights = vec![BTreeMap::<usize, u32>::new(); n];
        let mut readiness = vec![0; n];
        let mut traces = Vec::new();
        checkpoints::reports(context, &indices, &mut readiness, |producer, report| {
            on_report(producer, &report);
            let (_, trace, edges) = report;
            for (a, b) in edges {
                *weights[indices[&a]].entry(indices[&b]).or_default() += 1;
            }
            if !trace.is_empty() {
                traces.push(
                    trace
                        .into_iter()
                        .map(|block| indices[&block])
                        .collect::<Vec<_>>(),
                );
            }
        });
        let mut graph: Vec<Vec<usize>> = weights
            .iter()
            .map(|row| row.keys().copied().collect())
            .collect();
        for (b, &a) in predecessor.iter().enumerate() {
            if let Some(a) = a
                && !weights[a].contains_key(&b)
            {
                graph[a].push(b);
            }
        }
        let groups = components(&graph);
        let mut owner = vec![0; n];
        for (component, members) in groups.iter().enumerate() {
            for &member in members {
                owner[member] = component;
            }
        }
        let mut projections = vec![Vec::new(); groups.len()];
        for trace in traces {
            let mut by_component: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for block in trace {
                let component = owner[block];
                if groups[component].len() > 1 {
                    by_component.entry(component).or_default().push(block);
                }
            }
            for (component, mut projection) in by_component {
                let mut seen = BTreeSet::new();
                let valid = projection
                    .iter()
                    .take_while(|&&b| {
                        predecessor[b].is_none_or(|a| owner[a] != component || seen.contains(&a))
                            && seen.insert(b)
                    })
                    .count();
                projection.truncate(valid);
                if !projection.is_empty() {
                    projections[component].push(projection);
                }
            }
        }
        let mut edges = Vec::new();
        for (a, successors) in graph.iter().enumerate() {
            for &b in successors {
                if owner[a] != owner[b] {
                    edges.push((owner[a], owner[b]));
                }
            }
        }
        edges.sort_unstable();
        edges.dedup();
        let mut components = Vec::with_capacity(groups.len());
        let mut done = vec![false; n];
        let mut unmet = vec![0u64; n];
        let mut supported_prefix = 0;
        for (members, traces) in groups.iter().zip(&mut projections) {
            let protected = shared_prefix(traces, self.required);
            supported_prefix += protected.len();
            for &a in members {
                for (&b, &weight) in &weights[a] {
                    if owner[a] == owner[b] {
                        unmet[b] += u64::from(weight);
                    }
                }
            }
            let mut order = Vec::with_capacity(members.len());
            for position in 0..members.len() {
                let next = protected.get(position).copied().unwrap_or_else(|| {
                    *members
                        .iter()
                        .filter(|&&b| {
                            !done[b]
                                && predecessor[b].is_none_or(|a| owner[a] != owner[b] || done[a])
                        })
                        .min_by_key(|&&b| (unmet[b], b))
                        .expect("hard lane edges are acyclic")
                });
                done[next] = true;
                order.push(blocks[next]);
                for (&b, &weight) in &weights[next] {
                    if owner[next] == owner[b] {
                        unmet[b] -= u64::from(weight);
                    }
                }
            }
            components.push(ExecutionComponent {
                members: members.iter().map(|&i| blocks[i]).collect(),
                order,
            });
        }
        let mut incoming = vec![0; groups.len()];
        let mut successors = vec![Vec::new(); groups.len()];
        for &(a, b) in &edges {
            incoming[b] += 1;
            successors[a].push(b);
        }
        let priority = |component: usize| {
            let first = components[component].order()[0];
            (Reverse(readiness[indices[&first]]), component)
        };
        let mut ready: BTreeSet<_> = (0..groups.len())
            .filter(|&i| incoming[i] == 0)
            .map(priority)
            .collect();
        let mut order = Vec::with_capacity(n);
        while let Some((_, component)) = ready.pop_first() {
            order.extend_from_slice(components[component].order());
            for &next in &successors[component] {
                incoming[next] -= 1;
                if incoming[next] == 0 {
                    ready.insert(priority(next));
                }
            }
        }
        ExecutionPlan {
            components,
            edges,
            supported_prefix,
            order,
        }
    }
}

impl<D: Digest> Ordering<D> for SccOrdering {
    const WHOLE_RANGE: bool = true;

    fn order(&self, context: &OrderingContext<D>) -> Vec<BlockRef<D>> {
        self.plan(context).order
    }
}

// After sorting, all traces with a given prefix are contiguous. The first and last
// traces in a threshold-sized window delimit the prefix shared by every producer in it.
fn shared_prefix(traces: &mut [Vec<usize>], required: NonZeroUsize) -> Vec<usize> {
    traces.sort_unstable();
    let depth = traces
        .windows(required.get())
        .map(|window| {
            window[0]
                .iter()
                .zip(&window[window.len() - 1])
                .take_while(|(a, b)| a == b)
                .count()
        })
        .max()
        .unwrap_or(0);
    if depth == 0 {
        return Vec::new();
    }
    let mut best = &[][..];
    let mut support = 0;
    for group in
        traces.chunk_by(|a, b| a.len() >= depth && b.len() >= depth && a[..depth] == b[..depth])
    {
        if group.len() >= required.get() && group.len() > support && group[0].len() >= depth {
            support = group.len();
            best = &group[0][..depth];
        }
    }
    best.to_vec()
}

fn serial<D: Digest>(blocks: Vec<BlockRef<D>>) -> ExecutionPlan<D> {
    let edges = (1..blocks.len()).map(|i| (i - 1, i)).collect();
    let components = blocks
        .iter()
        .map(|block| ExecutionComponent {
            members: vec![*block],
            order: vec![*block],
        })
        .collect();
    ExecutionPlan {
        components,
        edges,
        order: blocks,
        supported_prefix: 0,
    }
}

/// Iterative Kosaraju traversal keeps stack use independent of adversarial graph depth.
fn components(graph: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = graph.len();
    let mut reverse = vec![Vec::new(); n];
    for (from, edges) in graph.iter().enumerate() {
        for &to in edges {
            reverse[to].push(from);
        }
    }
    let mut seen = vec![false; n];
    let mut finished = Vec::with_capacity(n);
    for root in 0..n {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut stack = vec![(root, 0)];
        while let Some((node, cursor)) = stack.last_mut() {
            if *cursor == graph[*node].len() {
                finished.push(*node);
                stack.pop();
                continue;
            }
            let next = graph[*node][*cursor];
            *cursor += 1;
            if !seen[next] {
                seen[next] = true;
                stack.push((next, 0));
            }
        }
    }
    seen.fill(false);
    let mut groups = Vec::new();
    for root in finished.into_iter().rev() {
        if seen[root] {
            continue;
        }
        seen[root] = true;
        let mut members = Vec::new();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            members.push(node);
            for &next in &reverse[node] {
                if !seen[next] {
                    seen[next] = true;
                    stack.push(next);
                }
            }
        }
        members.sort_unstable();
        groups.push(members);
    }
    groups.sort_unstable_by_key(|members| members[0]);
    groups
}

#[cfg(test)]
mod tests;
