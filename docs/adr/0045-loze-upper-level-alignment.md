# 0045: Align cyberattacks-kg to the Loze upper-level ontology without rewriting claims

- Status: accepted
- Date: 2026-12-23

## Context

The domain ontology (`ontology/cyber.ttl`) uses STIX 2.1 objects as OWL classes with a project extension
(ADR 0015), but has no upper-level ontology tying happenings, repeatable software patterns, artefacts and
social organisations together.

The Loze ontology (`https://loze-ontology.org/`, published by Semantic Partners under CC BY 4.0, after E. J.
Lowe's four-category ontology with Eddy Zemach's schematic particulars) separates two things that fit this
graph directly:

- **Eventualities (`loze:Eventuality`)**: happenings modelled as first-class entities carrying participants
  (`loze:hasAgent`, `loze:hasAffected`, `loze:hasInstrument`), stages (`loze:isStageOf`) and time periods.
- **Schematic particulars (`loze:SchematicParticular`)**: repeatable entities that carry their own facts while
  being concretized across many real instances (`loze:isConcretizationOf`), avoiding OWL class punning.

## Decision

1. **Publish a non-breaking alignment module in `ontology/loze-alignment.ttl`** and load it into the ontology
   named graph (`GRAPH_ONTOLOGY`) alongside `ontology/cyber.ttl`:
   - Happenings: `cy:Attack` and `cy:Campaign` under `loze:Eventuality`; `cy:victim` under `loze:hasAffected`,
     `cy:attackedBy` under `loze:hasAgent`, `cy:usesSoftware` under `loze:hasInstrument`, and `cy:partOf`
     under `loze:isStageOf`.
   - Repeatable patterns and artefacts: `cy:Product` (`loze:SchematicParticular`, `loze:Artefact`),
     `cy:Software` (`loze:SchematicParticular`, `loze:InformationArtefact`), `cy:Vulnerability` and
     `cy:Weakness` (`loze:SchematicParticular`), `cy:Technique` (`loze:SchematicParticular`,
     `loze:Eventuality`), `cy:Mitigation` (`loze:SchematicParticular`, `loze:InformationArtefact`), and
     `cy:Source` (`loze:Text`).
   - Social entities: `cy:Organisation` under `loze:Organisation` and `cy:AttackerGroup` under `loze:Group`.
2. **Keep epistemic provenance in RDF 1.2 / per-claim named graphs (ADR 0016, ADR 0020).** `cy:Claim` and
   `cy:InferredFact` record who said a statement, with what quote and evidence grade; they are not rewritten
   as Loze eventualities.
3. **Keep flat attack date properties for now.** Loze's temporal relations (`loze:PeriodOfTime`, `loze:fromTime`,
   `loze:untilTime`) and social composition classes (`loze:Membership`, `loze:Parthood`) are reserved for
   future time-bounded relations that genuinely need intervals, such as ransomware affiliate movement and
   group rebrands (CQ8) or corporate ownership history.

## Consequences

- Existing IRIs, SHACL shapes, converters, prepared views and all existing tests stay untouched.
- SPARQL queries over the ontology graph can group entities across Loze categories (such as all schematic
  particulars or all eventualities and their participant roles).
- **Modelling note for Loze:** in Loze's suggested social extension, `loze:Actor` is restricted to `loze:Person`
  or `loze:Organisation`, and `loze:Group` consists only of persons. Unsanctioned AI agent swarms
  (`vocab:directing-party/unsanctioned-ai-agents`) are software artefacts acting as agents without a human
  operator directing the intrusion, so they fall outside `loze:Person` and `loze:Organisation` and are kept
  on `cy:directedBy` / `cy:aiRole` rather than forced under `loze:Person`.
