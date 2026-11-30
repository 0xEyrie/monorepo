//! Durable block custody and ordered delivery for Multimmit.
//!
//! Multimmit consensus agrees on transaction-block header digests and leaves block bodies to
//! marshal. Marshal keeps the complete blocks, reconstructs the order that finalized leader
//! proofs authenticate, and reports each block to the application in that order until the
//! application acknowledges it.
//!
//! # Lifecycle
//!
//! 1. [`open`](fn@open) opens storage and returns the [`Service`] and the [`BackfillBridge`].
//! 2. The caller attaches the bridge to its network resolver.
//! 3. [`Service::start`] returns the [`Mailbox`] and the [`ServiceHandle`].
//! 4. Consensus reports activity to the [`Mailbox`]; producers stage their blocks with
//!    [`Mailbox::stage_block`]. An engine whose application also reads activity reports to both
//!    through [`Reporters::from((marshal, application))`](crate::Reporters), and
//!    [`Service::relay`] gives it a [`Relay`] that broadcasts staged blocks.
//! 5. The application receives one [`Update`] per block in [`OutputIndex`] order and
//!    acknowledges each once it has durably applied it. Indices are canonical: an output's index
//!    is the sum of the producer-chain heights once it commits, so it is the same on every node.
//! 6. [`ServiceHandle::abort`] stops marshal; [`ServiceHandle::join`] returns its first
//!    failure.
//!
//! # Custom final order
//!
//! [`Config::with_ordering`] installs an [`Ordering`] implementation. Marshal authenticates a
//! history range, resolves its producer references, and passes bounded chain prefixes to
//! [`OrderingContext`]. The returned `Vec<BlockRef<_>>` may interleave chains freely, including
//! their proposed and extension regions, while retaining each chain's increasing height order.
//! Missing blocks outside that range reserve no output positions.
//!
//! Custom ordering waits for a finalized leader to commit the same history range on every node;
//! it does not emit that leader's locally growing final sweep. Without a policy, the existing
//! proposal-first traversal and immediate final sweeps remain in use. The same frozen policy
//! data must be available on every node and replay; see [`Ordering`]'s protocol contract. Local
//! report arrival or speculative execution progress cannot determine canonical output order.
//! `Ordering<D, T>` receives `Option<T>` from the proposal extension committed in each history
//! link. Both configuration builders use the existing codec for the same `T`; callbacks do not
//! implement or call serialization. Missing extension data appears as `None`.
//! Local pools can reuse that same implementation through [`OrderingContext::speculative`].
//! Those contexts have no authenticated epoch, history or base and grant no finality authority.
//!
//! [`Config::with_ordering_data`] optionally installs a pure [`OrderingData`] extractor. Marshal
//! reads the already committed bodies of every input, including replayed outputs, and freezes
//! their exact-reference metadata before calling the policy. Body I/O remains bounded and keeps
//! the synchronizer inbox live; the synchronous ordering hook performs no I/O or execution.
//! [`NoOrderingData`] preserves the ordinary path without adding body reads. This mechanism
//! adds no report collection after finality and does not change native context boundaries.
//!
//! [`SccOrdering`] builds an [`ExecutionPlan`] from producer-body data and hard lane order.
//! It plans each complete history range before delivery batching. Oversized ranges use the
//! common streaming serial order. Marshal publishes the canonical order of the component DAG.
//!
//! # Actors
//!
//! ```text
//!   consensus --hints--> router --> synchronizer --commits--> catalog --> delivery --> app
//!   producers --stage--> router -----------------------------> catalog --> promoter
//!                                         resolver <--> backfill --> catalog
//! ```
//!
//! - Router: runs staging, block subscriptions, floor installation and consensus hints for the
//!   public mailbox.
//! - Synchronizer: verifies leader proofs, reconstructs the finalized order, and commits it. It
//!   owns the scratch journals of its ancestry walks.
//! - Backfill: fetches missing L-QCs, histories and blocks from peers, and serves peers.
//! - Catalog: owns pending custody, finalized rows and the checkpoint.
//! - Delivery: owns the acknowledgement cursor and reports committed outputs to the application.
//! - Promoter: with immutable block retention, owns the immutable body archive and copies
//!   committed bodies into it.
//!
//! The catalog and delivery, and the catalog and the promoter, each need the other's mailbox, so
//! those mailboxes are created before the actors.
//!
//! # Durability
//!
//! - Custody: a staged block is recoverable after a crash once its [`Custody`] resolves.
//! - Checkpoint cut: a commit makes its finalized rows durable before it publishes the checkpoint
//!   that names them, so after a crash an output is either absent or recoverable with its body.
//! - Acknowledgement cursor: only delivery's durable cursor suppresses redelivery after a crash.
//!   Contiguous acknowledgements share one cursor sync.
//!
//! A storage failure stops the actor that owns the store, the supervisor then stops every actor,
//! and [`ServiceHandle::join`] returns the failure. No actor keeps using a store after a failed
//! mutation.
//!
//! # State sync
//!
//! - [`Start::Floor`] seeds a fresh namespace from a caller-authenticated [`Floor`].
//! - [`Mailbox::install_floor`] verifies and installs a newer floor while marshal runs, and
//!   resets delivery to it.
//! - [`Mailbox::floor_at`] serves the newest retained floor at or below an output index, which
//!   another node can install to resume at the same indices.
//! - [`Mailbox::prune`] drops what the newest floor at or below an output index makes obsolete,
//!   keeping that floor servable.

mod actors;
mod bodies;
mod config;
pub mod dependencies;
mod mailbox;
mod open;
pub mod ordering;
mod protocol;
mod relay;
mod service;
mod storage;
#[cfg(test)]
mod tests;
mod types;
mod verifier;
mod wire;

pub use crate::multimmit::actors::util::Completion;
pub use actors::backfill::{BackfillBridge, BackfillSubscriber};
pub use config::{
    ArchiveConfig, ArchiveMode, Capacities, Config, ConfigError, Limits, Retention, Start,
};
pub use dependencies::{
    CheckpointReport, ExecutionComponent, ExecutionPlan, MAX_CHECKPOINTS, MAX_DEPENDENCY_EDGES,
    SccOrdering, checkpoint_codec,
};
pub use mailbox::Mailbox;
pub use open::OpenError;
pub use ordering::{MAX_ORDERING_BLOCKS, NoOrderingData, Ordering, OrderingContext, OrderingData};
#[cfg(any(test, feature = "mocks"))]
pub(crate) use protocol::fuzz;
pub use relay::Relay;
pub use service::{Service, ServiceHandle, open};
pub use types::{
    Custody, Error, Failure, Families, Floor, LqcVerifier, MarshalProgress, OutputIndex, Update,
};
pub use verifier::{InvalidLqc, SchemeVerifier};
pub use wire::BackfillKey;
