# Paper M · Auditing security benchmarks

**Private research drafts.** Keep this repository access-restricted pending coordinated disclosure, author review and publication clearance.

## Papers

| Study | Article | Supplement | Source |
|---|---|---|---|
| Which counts should a security benchmark report? Exact recovery and the cost of early discovery | [PDF](journal/joint-counts.pdf) | [PDF](journal/joint-supplement.pdf) | [Article](journal/joint-counts.tex) · [Supplement](journal/joint-supplement.tex) |
| What must a runtime security monitor capture? Synthesizing capture-sufficient configurations | [PDF](journal/telemetry-config.pdf) | [PDF](journal/supplement.pdf) | [Article](journal/telemetry-config.tex) · [Supplement](journal/supplement.tex) |
| How shared test order changes ranking stability | [Journal draft](journal/computers-security.pdf) | [Earlier draft](journal/paper.pdf) | [Source](journal/computers-security.tex) |

The joint-count study is the current lead manuscript. The other papers and the [earliest reading copy](review/READING_COPY.pdf) are related drafts that share evidence. They are not independent replications. The original attribution statements remain in the papers.

## Reproduce the analysis

Use Bash, GNU utilities and Python 3.14 with the versions in [requirements.txt](requirements.txt). Run from the repository root.

```sh
bash verify.sh
```

This checks the file manifest, finite mathematical controls, policy curves, discovery certificates, external comparisons and the joint-count results. It needs no network, elevated access or live monitoring service. To run only the small synthetic count example, use `python3 -IB joint/tool.py`.

### Evidence and limitations

- [Joint counts](joint/results.csv) contains 384 design and pair combinations. The [Linux score tables](joint/coded-comparisons.json.gz) retain integer context and template indices and signed scores, without raw logs. The flow and network simplex implementations use this same input. Their agreement does not independently verify the original observations.
- [Public reporting](reporting/) contains four years of summary comparisons. [Coded panels](reporting/panels.json) store the width and the binary exception indicator for each uncertain file in the original order. Only widths determine the prospective policy. The [oracle witnesses](reporting/orders.npz) use known outcomes solely to verify the retrospective bound. The earlier-period prediction failed in two of three annual comparisons.
- [External comparisons](external/) contains coded data and reference outputs. The [model](model/), [reference sensitivity](assurance/), [extensions](extension/), [historical analyses](final/) and [earlier checks](review/) provide supporting calculations. Some historical utilities need original private evidence or additional dependencies such as Z3 and are outside the snapshot test.
- Complete original reports, raw machine captures, live collection tooling, working notes and private archives are held separately. To redo name matching and raw eligibility checks from the separately retained public reports, run `bash reporting/verify.sh /path/to/public-inputs`. The four input hash lists pin the original data. The default offline checks start from derived tables.

The analyses concern finite comparisons. They do not measure deployment frequency, attacks or time saved. All results remain subject to independent human review.
