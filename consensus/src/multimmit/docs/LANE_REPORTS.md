# Lane body reports and finalized dependency ordering

An application may include incremental execution observations in the authenticated producer block. A report adds completed block references and directed observed conflicts for a canonical base. The empty report is valid. Producer identity comes from the containing lane. A block digest binds the exact bytes to the normal DA certificate and its recovery path. Ordinary proposal votes and view certificates carry only their native contents.

Marshal opens the committed producer ranges at their original finality boundaries, waiting for missing bodies through ordinary recovery. Custom ordering uses the history commitment opened by a finalized descendant. An immediate view-local final sweep can gain additional witnesses, so it waits for this common boundary. A replaceable body-data projection provides immutable input to the ordering policy. An empty implementation is sufficient. The policy groups bounded increments by authenticated producer and eligible base and deduplicates support. No additional consensus round or report collection is required.

Hard lane edges and observed conflict edges form the graph. Condense strongly connected components first. Choose a lane-valid common relative prefix within each cyclic component when supported by f+1 distinct producers. Resolve ties and insufficient support deterministically. Ready components may speculate concurrently. For publication, prefer the component whose first executable block has the most distinct producer completion reports, then break ties by canonical component rank. A completion carried in this cut may come from its base or up to 1,024 prior output positions. Such older observations may influence only this choice among ready components. Conflict edges and cyclic prefix support require the exact cut base. A missing edge never authorizes applying an unvalidated draft. The application's canonical state transition verifies the cached inputs or executes again. The DA quorum, the SCC preference threshold and final execution certification have distinct roles.

## Epoch limits and empty implementations

Install the extractor with `Config::with_ordering_data` and the planner with
`Config::with_ordering(SccOrdering::new(required), ())`. An unconfigured extractor
or `NoOrderingData` leaves body data empty. Each nonempty body report uses the
`checkpoint_codec` bounds of 32 new completions and 32 new edges. The planner
deduplicates across bodies of the same producer in lane-height order. Native
epoch configuration assigns each producer to at most one lane.

A whole finalized range of up to 1,024 blocks is planned before any delivery
batch is published. Larger ranges use the same streaming height/chain order on
every replica. Recovery checks an already-published prefix against that order.
Ordinary archive and custody retention must cover the application's recovery
window. A producer's next lane block is the opportunity to publish a report.

The application block-body format and ordering policy are an epoch configuration. Deploy identical codecs, limits and rules on all replicas and isolate incompatible epochs with separate namespaces. The ordinary DA certificate format is unchanged.
