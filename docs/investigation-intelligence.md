# Investigation Intelligence Pipeline

`InvestigationIntelligence.analyze(input)` coordinates the existing observation adapter, page-intent interpreter, and claimed-vs-observed analyzer. It adds no classification rules, case store, or evidence ledger, and is not connected to the investigation engine or frontend.

## Input and execution

The input follows the adapter contract: `caseSchema` (required, with an `id`), and optional `liveInspection`, `interactiveEvents`, `expectedSequence`, `actionResponses`, `evidenceRefs`, and `artifacts`. The pipeline runs in order:

1. `LiveObservationAdapter.normalize(input)` validates and normalizes case-scoped observation and evidence metadata.
2. `PageIntentInterpreter.interpret(observation)` derives purpose, requested actions, requested information, and behavior summaries.
3. `ClaimedVsObservedAnalyzer.analyze({ observation, pageIntent })` extracts displayed claims and compares only where its existing rules support a comparison.

The primary entry point is `analyzeInvestigationIntelligence(input)`; the class method `InvestigationIntelligence.analyze(input)` is also available.

## Output

The report exposes case identity, observation summary and completeness, purpose, requested actions and information, observed behavior, claims, comparisons, evidence references/provenance, per-result evidence strengths, limitations, errors, and component identifiers/statuses. Original component outputs remain under `componentOutputs` with their source provenance and component-specific distinctions.

There is no aggregate confidence, trust percentage, safety verdict, or recommendation. Evidence strength values remain the originating components’ qualitative measures; they are not probabilities.

## Partial failures and limitations

An adapter error is returned as a component-scoped error and later components are marked skipped. If interpretation fails, the normalized observation remains available. If claim analysis fails, the observation and interpreter result remain available. Adapter-reported errors and all component limitations are retained in the report.

Unavailable evidence is not replaced with empty observations claimed to be complete. Configured form actions remain configuration, blocked requests remain blocked attempts, action acknowledgements do not establish operation success, and displayed identity wording does not verify ownership. The output is constrained by the adapter’s partial rendered-page and navigation coverage; it is not a final decision engine.
