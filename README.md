# trustgraph

A hosted audit and trace service built around one write-once evidence log, with every index, link and metric a view that can be rebuilt from it.

The governing documents are in `docs/`:

- `audit-service-design-v1.md`: the design. The implementation must not drift from it.
- `audit-service-implementation-v1.md`: stack, layout, contracts and milestones.
- `audit-service-staged-delivery-v1.md`: what each stage delivers and how it is tested.

Work is delivered in stages 0 to 9, one pull request per stage.
