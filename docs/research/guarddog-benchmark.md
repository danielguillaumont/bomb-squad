# Bomb Squad and GuardDog on the same packages

Every figure here comes from one of four benchmark runs, all on the same dataset commit. Three ran on `main`, two on 2026-11-27 and one on 2026-11-28. The fourth ran on 2026-11-28 from a pull request branch. The pins are in [Runs](#runs).
- **Updates and benign detonation:** run [46090723283](https://github.com/danielguillaumont/bomb-squad/actions/runs/46090723283) measured [updates and detonation](#updates-and-detonation-of-the-benign-packages) on the benign packages.
- **Malicious detonation:** run [46112205761](https://github.com/danielguillaumont/bomb-squad/actions/runs/46112205761) [detonated the malicious samples](#detonation-of-the-malicious-samples) too.

- **Second held-out sample:** run [46211970976](https://github.com/danielguillaumont/bomb-squad/actions/runs/46211970976), on `main` at `d494f63` (2026-11-29), with seed 2028 and the rules after the changes below. Its packages share none with the development or first held-out runs. The README's figures are from it. See [Second held-out sample](#second-held-out-sample).
- **Held-out sample:** GitHub Actions run [46075004726](https://github.com/danielguillaumont/bomb-squad/actions/runs/46075004726), Bomb Squad 2.0.1 at commit `4562013`. Its 400 malicious and 400 benign packages share none with the development runs. Its protocol was [fixed before it ran](../methodology.md#how-the-benchmark-works). [Its results](#held-out-sample) are the less in-sample measure.
- **Development sample:** run [46066816294](https://github.com/danielguillaumont/bomb-squad/actions/runs/46066816294), at commit `63c1026`, on the same 400 and 400 packages as the [development runs](#development-runs) whose rule counts shaped the rules. [Its results](#development-sample) are in-sample.

## What was measured

Both tools read the same unpacked packages and neither runs them. Bomb Squad runs `scan --package`, as `bombsquad diff` reviews a release. GuardDog 3.2.0 runs its local scan, which uses its source-code rules; its registry-metadata rules need package metadata and do not run.

- **Malicious:** 200 npm and 200 PyPI samples per run from the DataDog malicious-software-packages-dataset, one version per package name. The development sample uses seed 2026. The held-out sample uses seed 2027 and leaves out every package the development runs chose.
- **Benign:** 200 npm and 200 PyPI packages per run, sampled from the 1,000 most-downloaded in each ecosystem, each at its highest release published on or before the dataset commit's date. The held-out sample draws from the 800 that the development runs did not use. Releases over the 100 MB download limit are left out, so the PyPI benign denominator is 197 in the held-out sample and 195 in the development sample.
- **Detectors:** Bomb Squad at a high finding, and at a review or high finding. GuardDog at its risk label `high_risk`, at `suspicious` or `high_risk`, and at any matched rule, which is what its exit code reports.

Neither tool timed out or crashed on any package in either run. [Methodology](../methodology.md#how-the-benchmark-works) describes the harness. All packages are in the retrospective set: the dataset commit predates the cutoff, so the after-cutoff set is empty (see [What neither number shows](#what-neither-number-shows)).

## Held-out sample

| Ecosystem | Detector | Recall | False positives | Per 1,000 benign |
|---|---|---|---|---|
| npm | Bomb Squad, a high finding | 5.0% (10/200) | 0.5% (1/200) | 5.0 |
| npm | Bomb Squad, a review or high finding | 53.0% (106/200) | 3.0% (6/200) | 30.0 |
| npm | GuardDog, high risk | 65.0% (130/200) | 0.0% (0/200) | 0.0 |
| npm | GuardDog, suspicious or high risk | 70.0% (140/200) | 0.5% (1/200) | 5.0 |
| npm | GuardDog, any rule (its exit code) | 84.0% (168/200) | 40.0% (80/200) | 400.0 |
| PyPI | Bomb Squad, a high finding | 50.0% (100/200) | 1.5% (3/197) | 15.2 |
| PyPI | Bomb Squad, a review or high finding | 71.5% (143/200) | 8.6% (17/197) | 86.3 |
| PyPI | GuardDog, high risk | 86.5% (173/200) | 9.1% (18/197) | 91.4 |
| PyPI | GuardDog, suspicious or high risk | 88.5% (177/200) | 14.7% (29/197) | 147.2 |
| PyPI | GuardDog, any rule (its exit code) | 97.5% (195/200) | 82.7% (163/197) | 827.4 |

GuardDog finds more malicious packages at every pair of thresholds, in both ecosystems, as in the development sample. On npm it also flags fewer popular releases: 0.5% (1/200) at suspicious or high risk, against Bomb Squad's 3.0% (6/200) at review or high. On PyPI, Bomb Squad flags fewer: 8.6% (17/197) against 14.7% (29/197).

Both tools score higher on npm here than in the development sample (Bomb Squad 53.0% against 45.0%, GuardDog 70.0% against 66.0%). So the difference between the two samples is not only Bomb Squad's tuning: the samples differ too, and 200 packages is a small sample.

**Restricted to packages where Bomb Squad found an install-time entry point:**

| Ecosystem | Packages | Bomb Squad, high | Bomb Squad, review or high | GuardDog, high risk | GuardDog, suspicious or high risk |
|---|---|---|---|---|---|
| npm (an npm lifecycle script or `binding.gyp`) | 125 | 8.0% (10/125) | 84.8% (106/125) | 73.6% (92/125) | 80.8% (101/125) |
| PyPI (a Python entry point) | 185 | 54.1% (100/185) | 77.3% (143/185) | 90.3% (167/185) | 92.4% (171/185) |

**The tools miss different packages.** At review or high (Bomb Squad) against suspicious or high risk (GuardDog):

| Ecosystem | Both | Bomb Squad only | GuardDog only | Neither | Either tool, recall | Either tool, false positives |
|---|---|---|---|---|---|---|
| npm | 88 | 18 | 52 | 42 | 79.0% (158/200) | 3.0% (6/200) |
| PyPI | 136 | 7 | 41 | 16 | 92.0% (184/200) | 19.3% (38/197) |

**The same PyPI pattern recurs.** 76 of the 200 PyPI samples have the findings of the 64 in the development sample: an encoded PowerShell command, downloading and evaluating code, run from install. All 76 are dated February to May 2023 in the dataset. Both tools flag all 76, so this sample is held out by package but not by campaign. On the other 124:
- Bomb Squad finds 19.4% (24/124) at a high finding and 54.0% (67/124) at review or high;
- GuardDog finds 78.2% (97/124) at high risk and 81.5% (101/124) at suspicious or high risk.

**Where Bomb Squad loses here:**
- **No install-time entry point found:** 73 npm and 15 PyPI samples, none of which Bomb Squad flags. GuardDog labels 50.7% (37/73) and 40.0% (6/15) of them high risk.
- **An entry point, but nothing above info:** 21 npm and 42 PyPI samples. 6 and 27 of them have no finding at all; the rest have only info findings, among them BS-PRC-001 in 14 of the 15 other npm samples and all 15 other PyPI samples.
- **npm severity:** 91 of Bomb Squad's 106 npm detections rest only on BS-NET-003 at review. This time one popular npm release has that finding too: esbuild 0.28.2, whose `postinstall` script downloads its platform binary from the npm registry when the optional dependency that holds it is missing.
- **False positives at review or high:**
  - npm, 6: invisible characters (BS-UC-001) in 5, and esbuild's network access;
  - PyPI, 17: invisible characters in 6, code that runs at every Python start (BS-EP-001) in 6, text evaluated as code (BS-DE-006) in 5, network access (BS-NET-003) in 4, and the whole environment collected (BS-ENV-001) in 1. A package can have several.

  Four are at high, and all four were checked by hand. No code is hidden in any of them:
  - **iconv-lite** (npm), BS-UC-001: private-use and zero-width characters in its generated character-set tables, which are data.
  - **django** (PyPI), BS-UC-001: direction-changing and zero-width characters inside the Unicode ranges of the vendored, minified XRegExp.
  - **onnxruntime** (PyPI), BS-OB-001: an ASCII diagram in a docstring, with an arrow head and a bar 113 spaces in. The narrowed rule still counts these as code, because they are a word and an operator.
  - **ansible-core** (PyPI), BS-EX-001: Bomb Squad took `ansible/modules/setup.py`, Ansible's fact-gathering module, for a build script. Neither pip nor `python setup.py` runs it, so this is a fault in Bomb Squad, not only a noisy rule.

  These were found after the held-out run. The ansible-core fault was fixed afterwards: in a package, a `setup.py` below the project root is now reported at info. The figures above are from before the fix, and the fix makes this sample in-sample for it, so a later measure needs a new sample.

## Second held-out sample

Run [46211970976](https://github.com/danielguillaumont/bomb-squad/actions/runs/46211970976) (started 2026-11-29T01:37:04Z) ran on `main` at `d494f63`, after pull requests 60 to 66, with seed 2028, leaving out `2026:200,2026:5,+2027:200`: the packages of the development runs and of the first held-out run, malicious and benign. Its protocol was recorded in [pull request 66](https://github.com/danielguillaumont/bomb-squad/pull/66) before it was dispatched. The pins are as in [Runs](#runs), with version pairs on and no detonation. One benign PyPI release could not be prepared and is left out.

| Ecosystem | Detector | Recall | False positives | Per 1,000 benign |
|---|---|---|---|---|
| npm | Bomb Squad, a high finding | 29.0% (58/200) | 0.5% (1/200) | 5.0 |
| npm | Bomb Squad, a review or high finding | 36.0% (72/200) | 1.0% (2/200) | 10.0 |
| npm | GuardDog, high risk | 58.5% (117/200) | 0.0% (0/200) | 0.0 |
| npm | GuardDog, suspicious or high risk | 64.5% (129/200) | 1.0% (2/200) | 10.0 |
| npm | GuardDog, any rule (its exit code) | 83.5% (167/200) | 31.5% (63/200) | 315.0 |
| PyPI | Bomb Squad, a high finding | 63.0% (126/200) | 4.0% (8/199) | 40.2 |
| PyPI | Bomb Squad, a review or high finding | 70.5% (141/200) | 9.5% (19/199) | 95.5 |
| PyPI | GuardDog, high risk | 83.0% (166/200) | 9.5% (19/199) | 95.5 |
| PyPI | GuardDog, suspicious or high risk | 83.5% (167/200) | 15.1% (30/199) | 150.8 |
| PyPI | GuardDog, any rule (its exit code) | 97.5% (195/200) | 84.4% (168/199) | 844.2 |

- **GuardDog finds more** at every pair of thresholds. At high, Bomb Squad flags fewer popular PyPI releases: 4.0% (8/199) against 9.5% (19/199). The two samples differ, so this run does not show how much the rule changes since the first held-out run added: on npm both tools score lower here than there.
- **Restricted to packages with an entry point Bomb Squad found:** npm 48.3% (72/149) at review or high against GuardDog's 61.7% (92/149) at suspicious or high risk; PyPI 75.8% (141/186) against 85.5% (159/186). Where it found none (51 npm and 14 PyPI samples), Bomb Squad flags nothing, and GuardDog labels 37 and 8.
- **The tools miss different packages.** At review or high against suspicious or high risk: npm, both 59, Bomb Squad only 13, GuardDog only 70, neither 58, so either tool finds 71.0% (142/200) with false positives in 1.5% (3/200). PyPI: both 125, Bomb Squad only 16, GuardDog only 42, neither 17, so 91.5% (183/200), with false positives in 20.6% (41/199).
- **The same PyPI pattern recurs.** 66 PyPI samples have the findings of the recurring pattern above (BS-DE-001, BS-EN-001, BS-NET-001 and BS-PRC-001), all dated February and March 2023. Both tools flag all 66 at their highest level. On the other 134, Bomb Squad finds 44.8% (60/134) at high and 56.0% (75/134) at review or high; GuardDog 74.6% (100/134) at high risk and 75.4% (101/134) at suspicious or high risk.
- **npm:** 91 of the 200 malicious npm samples have no Bomb Squad finding at all, and 35 only BS-PRC-001 at info.
- **OpenSSF:** on the samples an OpenSSF report confirms, Bomb Squad finds 37.2% (68/183) of npm and 75.9% (129/170) of PyPI at review or high; GuardDog 66.1% (121/183) and 87.1% (148/170).
- **Updates:** diffing each benign release against the one before it, a new review or high finding is a false alarm in 0.5% (1/196) of npm and 1.5% (3/198) of PyPI updates, and a new high finding in none.
- **False positives at high, checked by hand.** Nine, none of which hides code:
  - BS-UC-001, invisible or direction-changing characters, in spacy, pypdf and bandit; BS-OB-001, code after whitespace padding, in ty, ast-serialize and sympy. These rules were not changed since the first held-out run.
  - **tsx** (npm), BS-EX-001 and BS-RC-001 at its main module: its bundled files hold an IPC client and server that connect over a local socket. Bomb Squad took the connection code in those bundled files as running on load. A fault of the new load-time analysis.
  - **modal** (PyPI), BS-EX-001 and BS-RC-001 on import: `socket.getaddrinfo` of an internal host name and `socket.gethostname()` in its cluster set-up, and a credential name in a docstring. The correlation does not show that what is read is sent.
  - **configargparse** (PyPI), BS-RC-001 in `setup.py`: it imports `socket` and calls `socket.gethostname()`. Importing a network module counts as network access for install-time code, so the correlation fires on a build script that sends nothing.

  Three of the nine come from the rules added after the first held-out run, BS-RC-001 and load-time analysis. They are left as they are while these figures are reported as held-out.
- **No after-cutoff measure:** the dataset commit predates the cutoff, so every figure here is retrospective.

## Development sample

| Ecosystem | Detector | Recall | False positives | Per 1,000 benign |
|---|---|---|---|---|
| npm | Bomb Squad, a high finding | 6.0% (12/200) | 0.0% (0/200) | 0.0 |
| npm | Bomb Squad, a review or high finding | 45.0% (90/200) | 1.5% (3/200) | 15.0 |
| npm | GuardDog, high risk | 59.5% (119/200) | 1.0% (2/200) | 10.0 |
| npm | GuardDog, suspicious or high risk | 66.0% (132/200) | 2.0% (4/200) | 20.0 |
| npm | GuardDog, any rule (its exit code) | 84.5% (169/200) | 36.0% (72/200) | 360.0 |
| PyPI | Bomb Squad, a high finding | 40.5% (81/200) | 3.1% (6/195) | 30.8 |
| PyPI | Bomb Squad, a review or high finding | 65.5% (131/200) | 11.8% (23/195) | 117.9 |
| PyPI | GuardDog, high risk | 88.5% (177/200) | 10.3% (20/195) | 102.6 |
| PyPI | GuardDog, suspicious or high risk | 91.0% (182/200) | 15.9% (31/195) | 159.0 |
| PyPI | GuardDog, any rule (its exit code) | 96.5% (193/200) | 86.2% (168/195) | 861.5 |

GuardDog finds more malicious packages than Bomb Squad at every pair of thresholds, in both ecosystems. Its exit code flags 36.0% of popular npm releases and 86.2% of popular PyPI releases, so its risk labels are the fair comparison.

**Restricted to packages where Bomb Squad found an install-time entry point**, the comparison Bomb Squad is built for:

| Ecosystem | Packages | Bomb Squad, high | Bomb Squad, review or high | GuardDog, high risk | GuardDog, suspicious or high risk |
|---|---|---|---|---|---|
| npm (an npm lifecycle script or `binding.gyp`) | 114 | 10.5% (12/114) | 78.9% (90/114) | 64.9% (74/114) | 73.7% (84/114) |
| PyPI (a Python entry point, such as `setup.py`, a build backend or a `.pth` file) | 176 | 46.0% (81/176) | 74.4% (131/176) | 92.6% (163/176) | 94.9% (167/176) |

**The tools miss different packages.** At review or high (Bomb Squad) against suspicious or high risk (GuardDog):

| Ecosystem | Both | Bomb Squad only | GuardDog only | Neither | Either tool, recall | Either tool, false positives |
|---|---|---|---|---|---|---|
| npm | 70 | 20 | 62 | 48 | 76.0% (152/200) | 2.5% (5/200) |
| PyPI | 126 | 5 | 56 | 13 | 93.5% (187/200) | 23.1% (45/195) |

**One pattern carries much of the PyPI recall.** 64 of the 200 PyPI samples, all dated February or March 2023 in the dataset, have the same Bomb Squad findings: an encoded PowerShell command, downloading and evaluating code, run from install. Both tools flag all 64. On the other 136, Bomb Squad's recall is 12.5% (17/136) at a high finding and 49.3% (67/136) at review or high, and GuardDog's is 83.1% (113/136) at high risk and 86.8% (118/136) at suspicious or high risk.

### Where Bomb Squad loses in the development sample

- **Payloads that run on import or require.** 84 npm and 24 PyPI samples have no install-time entry point that Bomb Squad found, and Bomb Squad flags none of them. GuardDog labels 53.6% (45/84) of those npm samples and 58.3% (14/24) of those PyPI samples high risk.
- **Install-time code with nothing above info.** Of the samples where Bomb Squad found an entry point, it reports nothing at review or high for 26 npm and 45 PyPI samples. 13 of those npm samples and 25 of those PyPI samples have no finding at all. The rest have only info findings, among them BS-PRC-001, "Starts other programs", in 12 of the 13 other npm samples and 19 of the 20 other PyPI samples.
- **npm severity.** Bomb Squad rates few npm samples high: 6.0% (12/200). 72 of its 90 npm detections rest only on BS-NET-003, "Opens network connections", at review. No benign npm release in this sample has that finding at review or high, but a reviewer still has to read the code to tell the two apart.
- **PyPI false positives.** At review or high, Bomb Squad flags 23 of 195 popular PyPI releases:
  - invisible or direction-changing characters (BS-UC-001) in 9;
  - text evaluated as code (BS-DE-006) in 6, network access (BS-NET-003) in 5, and code that runs at every Python start (BS-EP-001) in 4, such as setuptools' `.pth` file;
  - packed or obfuscated code (BS-OB-002) in 2;
  - a package can have several.

  Six are at high. Three are invisible characters in pylint, jupyterlab and jupyterlab-widgets. Two are BS-OB-001, "Hides code after a long run of whitespace", and were checked by hand:
  - in uv, the padding is a test snapshot of an error caret;
  - in google-cloud-firestore, it is a docstring line wrapped after 534 spaces.

  No code is hidden in either. The sixth is BS-EX-001 in nodeenv: its `setup.py` imports the module, and that module both opens network connections and names `.npmrc` in a shell template.
- **npm false positives:** three, all invisible characters (BS-UC-001), in recharts, vite and date-fns.

## Samples an OpenSSF report confirms

Run [46172764843](https://github.com/danielguillaumont/bomb-squad/actions/runs/46172764843) (started 2026-11-28T17:52:43Z) scanned the development sample again on `main`, at commit `af44245`. It looked up each malicious sample in [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages) at commit `efc03f62e0d3` (2026-11-28). A report confirms a sample when it lists the sample's version or affects all versions. That holds for 173 of the 200 npm samples and 169 of the 200 PyPI samples.

| Ecosystem | Detector | Recall on the confirmed samples |
|---|---|---|
| npm | Bomb Squad, a high finding | 7.5% (13/173) |
| npm | Bomb Squad, a review or high finding | 49.7% (86/173) |
| npm | GuardDog, high risk | 64.7% (112/173) |
| npm | GuardDog, suspicious or high risk | 71.7% (124/173) |
| PyPI | Bomb Squad, a high finding | 48.5% (82/169) |
| PyPI | Bomb Squad, a review or high finding | 69.8% (118/169) |
| PyPI | GuardDog, high risk | 91.1% (154/169) |
| PyPI | GuardDog, suspicious or high risk | 94.1% (159/169) |

- **The rest:** for npm, a report names the package but not plainly this version for 5 samples, and no report names 22. For PyPI, the counts are 1 and 30.
- **Against the whole sample, in the same run:** Bomb Squad flags 90/200 npm and 131/200 PyPI samples at review or high. So it flags 4 of the 27 npm samples and 13 of the 31 PyPI samples no report confirms. GuardDog at high risk flags 119/200 and 177/200, so 7 of the 27 and 23 of the 31.
- **In-sample:** this is the development sample, whose rule counts shaped the rules, scanned after BS-ENV-001 was widened from its detonation gaps. These figures are not held out.
- A sample no report confirms is not shown to be benign. DataDog's dataset labels it malicious, and OpenSSF may not have a report for it.

## Where the comparison favours one tool

- **Selection.** The DataDog README says most of its samples were found by GuardDog. Samples GuardDog missed are less likely to be in the dataset, so its recall here is an upper estimate.
- **Scope.** Bomb Squad reports what runs without anyone choosing to run it: install hooks, `.pth` files, build backends and the code they reach. A package whose payload runs when it is imported or required, and not on install, has no entry point for Bomb Squad and is a miss here by design. GuardDog reads every file.
- **Rules seen.** Bomb Squad's rules changed after the development runs listed below, which used the development sample's packages, so that sample's figures are in-sample for Bomb Squad. The changes were made from rule counts and error lines, and from benign packages inspected by hand, not from reading malicious samples. No rule changed between the held-out run and its figures being published. Two later fixes changed what package mode counts as run on install: a `setup.py` below the project root ([pull request 38](https://github.com/danielguillaumont/bomb-squad/pull/38)) and npm `prepare` scripts ([pull request 43](https://github.com/danielguillaumont/bomb-squad/pull/43)). The held-out figures are from before both. BS-ENV-001 was then widened to the whole environment held in a value and sent or serialised, after detonation run [46112205761](https://github.com/danielguillaumont/bomb-squad/actions/runs/46112205761) on the development sample found 5 samples that sent the fake credentials while the static scan reported network access (BS-NET-003) for them but no collection of credentials or of the environment (BS-CR-001, BS-ENV-001, BS-EX-001). It was written from those counts and rule IDs, not from reading the samples, and makes the development sample more in-sample. Run [46170734653](https://github.com/danielguillaumont/bomb-squad/actions/runs/46170734653) (commit `18f742c`, started 2026-11-28T17:29:55Z) scanned the same sample after the change, without detonation. Those 5 samples rose from review to high, each now with BS-ENV-001 and BS-EX-001, and no other package's result changed, malicious or benign, nor any update-diff false alarm. Bomb Squad's recall at high went from 12/200 to 14/200 on npm and from 81/200 to 84/200 on PyPI; at review or high it stayed 90/200 and 131/200, with false positives still 3/200 and 20/195. GuardDog at high risk, on the same packages: 119/200 npm and 177/200 PyPI. These figures are in-sample. The JavaScript changes in pull request 60 then raised npm recall at review or high to 91/200 on the same sample, with no change in false positives (see the second detonation run below). Pull request 61 then raised npm recall at high to 33/200 and at review or high to 92/200, again with no change in false positives, through BS-RC-001, a rule written after counting what the hooks of the programs-started gap samples run. Pull request 64, reading what a package does when it is loaded, raised recall at review or high to 109/200 on npm and 136/200 on PyPI, after it was narrowed on this sample's benign packages (see the third detonation run below). Pull request 65, BS-RC-001 for JavaScript and Python, then raised recall at high to 82/200 on npm and 113/200 on PyPI, with no change in false positives. The held-out packages were not used before that run, but near-identical packages of one campaign fall in both samples, such as the 76 and 64 PyPI samples above. GuardDog 3.2.0 was published to PyPI on 2026-08-12, before this dataset commit. GuardDog and the dataset both come from DataDog.
- **Precision** depends on the ratio of malicious to benign packages here, which is not the ratio in the wild. False positives per 1,000 benign releases do not. The run's `scores.md` gives precision on this mix.

## What neither number shows

- No findings does not mean safe, for either tool.
- Static analysis does not see code fetched after install, payloads gated on time or environment, or behaviour that only shows at run time.
- A popular release is assumed benign. A compromised release in the benign sample would count as a false positive.
- The after-cutoff split, packages DataDog found after the rules were frozen, is empty for this dataset commit. It is the measure of detection of the unknown, and it needs a later dataset commit.
- 200 packages per ecosystem is a small sample: a difference of a few packages is a difference of one or two percentage points.

## Updates and detonation of the benign packages

Run [46090723283](https://github.com/danielguillaumont/bomb-squad/actions/runs/46090723283) on `main` (started 2026-11-28T00:59:03Z, Bomb Squad 2.0.1 at commit `ea87b2b`) used the development sample's pins and packages, with version pairs and with detonation of the benign packages only. No malicious package was detonated, so detonation's recall is not measured.

Its static figures match the development sample's above, except for Bomb Squad's PyPI false positives. There it has 4 rather than 6 at high, and 20 rather than 23 at review. The difference is three packages, from two changes made after the development sample ran:

- google-cloud-firestore and uv lost their BS-OB-001 finding when that rule was narrowed in [pull request 34](https://github.com/danielguillaumont/bomb-squad/pull/34).
- pyzmq's BS-NET-003 finding came from `examples/cython/setup.py`, which is below the project root. Since [pull request 38](https://github.com/danielguillaumont/bomb-squad/pull/38), such a `setup.py` is reported at info.

GuardDog labelled every package the same in both runs.

### Updates

Each benign release was diffed with `bombsquad diff` against the highest lower version published before it, as the pull-request gate reviews an update. On an ordinary update every alarm is a false alarm.

| Ecosystem | Alarm | False alarms | Per 1,000 updates |
|---|---|---|---|
| npm | A new review or high finding | 0.5% (1/199) | 5.0 |
| npm | A new high finding | 0.0% (0/199) | 0.0 |
| npm | A new or changed entry point that installing runs | 0.0% (0/199) | 0.0 |
| npm | A new finding, or a publish signal at review | 14.1% (28/199) | 140.7 |
| PyPI | A new review or high finding | 2.1% (4/194) | 20.6 |
| PyPI | A new high finding | 1.0% (2/194) | 10.3 |
| PyPI | A new or changed entry point that installing runs | 0.0% (0/194) | 0.0 |
| PyPI | A new finding, or a publish signal at review | 3.6% (7/194) | 36.1 |

- **Denominators:** one release in each ecosystem had no earlier release. The 5 PyPI releases over the download limit are left out, as above. No diff failed.
- **New findings:** BS-UC-001 (invisible characters) in 1 npm and 3 PyPI updates, 2 of them at high, and BS-NET-003 in 1 PyPI update.
- **Publish signals:** on npm, 27 updates raised only a signal: a new publisher in 16, a maintainer change in 11 and a changed repository in 8, some with more than one. On PyPI, 3 updates changed their declared repository. PyPI does not publish uploaders, so it has no publisher signal.
- **Entry points listed but not run:** 8 npm and 26 PyPI updates added or changed workflows, git hooks, agent files, `conftest.py` in sdists, or npm `prepare` scripts. Installing runs none of them, so they are not counted as alarms.
- **Time:** the median diff took 0.2 seconds on npm and 1.1 seconds on PyPI, fetching both releases included.

### Detonation

| Ecosystem | Detonated | Errors or timeouts | Installed nothing | Wheel instead of sdist | Median seconds | Total seconds |
|---|---|---|---|---|---|---|
| npm | 200 | 0 | 0 | n/a | 2.7 | 547.2 |
| PyPI | 195 | 0 | 1 | 51 | 4.0 | 995.3 |

- **Flagged** (package code read or sent a fake credential, or wrote somewhere that persists): 0 of 200 npm and 0 of 195 PyPI packages.
- **Anything observed:** 0 of 200 npm and 5 of 195 PyPI packages. Four made network attempts, which only the sink answered, and four started a program.
  - The static scan predicted reportlab's network attempts (BS-NET-003 at review). The other three are gaps in the static rules.
  - It predicted two of the programs started (BS-PRC-001 at info). The other two are gaps.
  - The packages were not inspected further, so this is what was observed, not an explanation of it.
- **npm:** according to the registry metadata, none of the 200 releases has a `preinstall`, `install` or `postinstall` script, or a `binding.gyp`, so detonation ran none of their code. 22 have a `prepare` script, which a registry install does not run.
- **PyPI:** 51 sdists did not build in the sandbox, which reaches no package index and has only its preinstalled build backends, so the release's wheel was installed and imported instead. One package, mysqlclient, installed neither way: its sdist did not build, and the wheel tried after it did not install.
- **TLS:** in this run the sink recorded TLS by server name only, so a fake credential sent over HTTPS would have counted as read, not as sent. The sink has read TLS since.
- **Dependencies:** in this run no dependency was installed, so package code that loads one failed when it did. Detonation has installed declared dependencies since.

## Detonation of the malicious samples

Run [46112205761](https://github.com/danielguillaumont/bomb-squad/actions/runs/46112205761) (started 2026-11-28T05:27:59Z) detonated every package of the development sample, malicious and benign. It ran on a disposable Azure VM registered as an ephemeral runner for this one run and deleted after it. It ran from the branch of [pull request 50](https://github.com/danielguillaumont/bomb-squad/pull/50), Bomb Squad 2.0.1 at commit `5850c70`, with a 60-second limit per package and TLS read by the sink. Each package's declared dependencies were installed with it. It is the development sample, so its static figures are in-sample, and they are the same as [above](#development-sample): 90/200 npm and 131/200 PyPI at review or high. Its benign false positives match run 46090723283's.

| Ecosystem | Detector | Recall | False positives |
|---|---|---|---|
| npm | Detonation, a fake credential read or sent, or persistence | 5.5% (11/200) | 0.0% (0/200) |
| npm | Detonation, anything observed | 41.5% (83/200) | 0.0% (0/200) |
| npm | Bomb Squad review or high, or detonation flagged | 45.0% (90/200) | 1.5% (3/200) |
| PyPI | Detonation, a fake credential read or sent, or persistence | 1.5% (3/200) | 0.0% (0/195) |
| PyPI | Detonation, anything observed | 29.0% (58/200) | 2.6% (5/195) |
| PyPI | Bomb Squad review or high, or detonation flagged | 65.5% (131/200) | 10.3% (20/195) |

**Does detonation add recall?**
- **Flagged:** no, at this sample size. All 14 flagged samples (11 npm, 3 PyPI) were already flagged by Bomb Squad at review or high, and by GuardDog at suspicious or high risk. Combining detonation's flagged signal with Bomb Squad changes neither recall nor false positives.
- **Anything observed:** network attempts, DNS names or programs started were seen in some packages that Bomb Squad did not flag at review: 13 malicious npm and 24 malicious PyPI samples. Those 37 samples include 2 npm and 1 PyPI that GuardDog also missed at suspicious or high risk.
  - **Benign cost:** the same signal fires on 4 of 195 benign PyPI releases that Bomb Squad did not flag, and on no benign npm release.
  - **Not counted as a detector:** anything observed includes ordinary behaviour, so it is not counted as a detection and is not in the combined row.

**What it shows instead: gaps in the static rules.** A behaviour observed with no static finding predicting it is a gap (see [Methodology](../methodology.md#detonation)). Across the 400 malicious samples:

| Behaviour | npm | PyPI |
|---|---|---|
| Programs started | 14 | 2 |
| Network attempts | 6 | 15 |
| Fake credentials sent | 2 | 3 |
| Fake credentials read | 1 | 0 |

Each package counts once per behaviour. These point at the rules to improve next. The gaps where a credential was sent are in packages Bomb Squad flagged for another capability, so they do not change its recall.

**Cost:**

| Ecosystem | Set | Detonated | Timed out | Exited non-zero | Median seconds | Total seconds |
|---|---|---|---|---|---|---|
| npm | malicious | 200 | 3 | 44 | 6.1 | 3694.7 |
| npm | benign | 200 | 0 | 0 | 5.8 | 1312.5 |
| PyPI | malicious | 200 | 1 | 144 | 5.5 | 1648.7 |
| PyPI | benign | 195 | 3 | 1 | 9.5 | 2601.2 |

The whole job, both static tools and all 795 detonations, two at a time, took 1 hour 23 minutes.

**What limits these figures:**
- **Most PyPI samples failed:** 144 of the 200 malicious PyPI samples exited non-zero, often an sdist that would not build or an import that failed. What ran before the failure was traced, the rest was not.
- **One run per package:** each was a single 60-second run as a fresh user, with no real network. Payloads gated on time, host, a later run or a reachable server are not seen.
- **Dependencies:** their own install scripts are not run.
- **Nothing observed does not mean safe.**

**Faults found on the way**, before this run's figures were used:
- **Run 46104354115:** cancelled while fetching samples. The VM script failed to find the run it had dispatched under Windows PowerShell 5.1, and deleted the VM. The script now finds the run, and its `check` command makes the same GitHub calls without creating anything.
- **Run 46105123576:** completed but is not used, for two reasons:
  - The VM had no PowerShell, so Bomb Squad noted the PyPI samples' embedded PowerShell instead of analysing it, and PyPI static recall fell. The VM now installs a pinned PowerShell 7, and the benchmark refuses to run without PowerShell and records its version.
  - 27 scoped npm samples were rejected before detonation, because the dataset writes `@scope/name` as `@scope@name`. They are now detonated under their registry name.

### Second run, with what the gaps did

Run [46178152143](https://github.com/danielguillaumont/bomb-squad/actions/runs/46178152143) (started 2026-11-28T18:52:38Z) detonated the same 795 packages from `main` at `f1be2a2`, on a new disposable Azure VM. Its rows also keep the base names of the programs package code started and the call and port of its connections. They keep no commands, addresses or DNS names.

- **Same results:** every detonation figure in the recall table above came out the same. For npm: 11/200 flagged, 83/200 anything observed, 90/200 combined. For PyPI: 3/200, 58/200 with 5/195 false positives, and 131/200 with 20/195.
- **Gaps:** no fake credential was sent with no static finding predicting it, against 5 samples in the first run, after BS-ENV-001 was widened ([pull request 54](https://github.com/danielguillaumont/bomb-squad/pull/54)). The other gaps have the same counts: programs started in 14 npm and 2 PyPI samples, network attempts in 6 and 15, a fake credential read in 1 npm sample.
- **npm, programs started (14 samples):** `hostname` (10), `whoami` (6), `sh` (4), `base64` (2), and `awk`, `ls`, `node`, `printenv`, `sed` and `tr` (1 each). Each ran one install script. Bomb Squad reports network access (BS-NET-003) at review in the code that script runs in all 14, and puts 4 of them at high, but has no finding for starting a program (BS-PRC-001) in any. The code is read, and how it starts programs is missed. These are the rules to work on next.
- **Hidden module loads, tried on those 14:** [pull request 60](https://github.com/danielguillaumont/bomb-squad/pull/60) works out module names built from literals or decoded, other routes to `require`, Node's spawn bindings and code passed to `eval`, written from common hiding techniques without reading the samples. Run [46187650830](https://github.com/danielguillaumont/bomb-squad/actions/runs/46187650830) (commit `9aace4d`, started 2026-11-28T20:41:06Z) scanned the same 795 packages with it, without detonation. None of the 14 gained BS-PRC-001, so how they start programs is still not known. Two other malicious npm samples gained BS-NET-003. One of them is a network-attempt gap and rose from no finding to review, so npm recall at review or high went from 90/200 to 91/200 in-sample. No benign package's result changed.
- **What those 14 hooks run:** [pull request 61](https://github.com/danielguillaumont/bomb-squad/pull/61) adds counts of how each npm package's JavaScript is written, and the base names of the programs its install hooks run, to the benchmark rows. Run [46189881336](https://github.com/danielguillaumont/bomb-squad/actions/runs/46189881336) found that the hooks of 11 of the 14 do not run Node at all. They are shell commands, and among them 10 run `curl`, 9 `hostname` and 9 `whoami`. Bomb Squad reported their `curl` as network access, and had no rule for a hook that sends what those commands print. The new BS-RC-001 (high) reports a network tool given the output of `hostname`, `whoami`, `id` and similar. It was written from those program names, not from reading the samples. Run [46191628640](https://github.com/danielguillaumont/bomb-squad/actions/runs/46191628640) (commit `189b548`, started 2026-11-28T21:27:30Z) scanned the same 795 packages without detonation. 19 malicious npm samples have BS-RC-001, 9 of them among the 14, which now have a finding that predicts the programs they started. npm recall at high went from 14/200 to 33/200, and at review or high from 90/200 to 92/200. No benign package's result changed, npm or PyPI. These figures are in-sample.
- **PyPI, network attempts (15 samples):** port 53 in 13, port 80 in 9, 443 in 4 and 4444 in 2. Bomb Squad has no finding at all for 11 of them. A Python detonation installs the package and then imports it once, and the rows count both together. So they do not say whether this ran on install, or only on import, which Bomb Squad does not report.
- **npm, network attempts (6 samples):** port 443 in 5, 53 in 5 and 8089 in 1. **PyPI, programs started (2 samples):** `bash`, `dircolors` and `python`.
- **Cost:** the job took 1 hour 20 minutes. Median seconds per package were 5.7 and 5.6 for npm malicious and benign, and 5.1 and 9.0 for PyPI.
- **A failed start the same day:** the VM script's first attempt stopped right after asking Azure for the VM, because a warning from the Azure CLI was taken as an error. It deleted the group, and nothing was left. The script now stops only on a failed command ([pull request 57](https://github.com/danielguillaumont/bomb-squad/pull/57)).

### Third run, after BS-RC-001

Run [46197295825](https://github.com/danielguillaumont/bomb-squad/actions/runs/46197295825) (started 2026-11-28T22:34:02Z) detonated the same 795 packages from `main` at `42a952d`, after pull requests 60 to 62, on a new disposable Azure VM that was deleted after it.

- **Same detonation results:** 11/200 npm samples flagged and 83/200 with anything observed; 3/200 and 58/200 PyPI, with 5/195 false positives. Combined with Bomb Squad at review or high: 92/200 npm and 131/200 PyPI, with 3/200 and 20/195 false positives, the same as Bomb Squad alone.
- **Gaps closed:** programs started with no static finding predicting them fell from 14 npm samples to 5, and npm network attempts from 6 to 3. The 5 left run `sh` (3), `hostname` (2), and `awk`, `ls`, `printenv` and `whoami` (1 each). The PyPI gaps are unchanged: programs started in 2 samples, network attempts in 15.
- **Cost:** the job took 1 hour 20 minutes. Median seconds per package were 5.9 and 5.7 for npm malicious and benign, and 5.1 and 9.1 for PyPI.
- These figures are in-sample: BS-RC-001 was written from the second run's gaps on this sample.
- **Code that runs when a package is loaded:** most PyPI network gaps call a function of their own from top-level code, which runs on import, and Bomb Squad read only what installing runs. [Pull request 64](https://github.com/danielguillaumont/bomb-squad/pull/64) makes a package's `main` and `exports` and its top-level Python packages and modules entry points in package mode, and counts only their load-time code (see [Methodology](../methodology.md#code-that-runs-when-a-package-is-loaded)). Its first version raised benign false positives at review or high from 3/200 to 11/200 on npm and from 20/195 to 27/195 on PyPI: libraries that read the environment or evaluate text as they load, and calls that only make a socket or a connection pool. It was narrowed after inspecting those benign packages by hand. Run [46207528047](https://github.com/danielguillaumont/bomb-squad/actions/runs/46207528047) (commit `e3d31df`, started 2026-11-29T00:52:51Z) scanned the same 795 packages without detonation. Against this run: npm recall at review or high went from 92/200 to 109/200 and at high from 33/200 to 35/200; PyPI from 131/200 to 136/200 and from 84/200 to 87/200. False positives at review or high stayed 3/200 and 20/195, and at high 0/200 and 4/195; 9 benign packages gained an info finding. It closes few detonation gaps: 10 of the 15 PyPI network-gap samples still have no finding, and none of the 5 npm programs-started samples gained BS-PRC-001. These figures are in-sample, and the narrowing was tuned on this sample's benign packages.
- **Who and where it runs, from JavaScript and Python:** BS-RC-001 covered only shell. [Pull request 65](https://github.com/danielguillaumont/bomb-squad/pull/65) adds BS-RC-002 (info) for JavaScript and Python that reads the machine's or the user's name, such as `os.hostname()` or `getpass.getuser()`, and reports BS-RC-001 at an entry point whose code also has network access. It was written from the second run's program names and the shell rule, not from reading the samples. Run [46210245619](https://github.com/danielguillaumont/bomb-squad/actions/runs/46210245619) (commit `4dd8cce`, started 2026-11-29T01:15:03Z) scanned the same 795 packages without detonation. Against run 46207528047: npm recall at high went from 35/200 to 82/200, and PyPI from 87/200 to 113/200. At review or high it stayed 109/200 and 136/200. False positives at high stayed 0/200 and 4/195, and at review or high 3/200 and 20/195; 5 benign packages gained an info finding. GuardDog at high risk, on the same packages: 119/200 and 177/200. These figures are in-sample.

## Development runs

Before any figure was used, the first runs on a branch found faults in the harness and in Bomb Squad, fixed in [pull request 30](https://github.com/danielguillaumont/bomb-squad/pull/30):

| Run | What it showed | Fix |
|---|---|---|
| 46052046868 | GuardDog counted as flagging on any matched rule, including capability rules such as "opens network connections". Five malicious samples unpacked to nothing: their member names cannot exist on Windows and were skipped. Most PyPI misses were `setup.py` running a command that Bomb Squad noted only as a process start. | GuardDog scored by its risk label as well. Unportable names renamed instead of skipped. Literal commands in Python and JavaScript process calls analysed as shell; local Python imports followed. |
| 46055333444 | A Bomb Squad crash was scored as a clean scan. Workflows, git hooks, agent settings and `conftest.py` shipped in sdists made most benign PyPI false positives. Flag emoji, in-word zero-width non-joiners and Markdown table padding were reported. | Output without a result counts as an error. Package mode. The three text patterns narrowed. A file with a mismatched byte order mark no longer stops the scan. |
| 46060295931 | Two malicious npm samples stopped the PowerShell parser: a malformed assembly-qualified type name throws on .NET. Benign `setup.py` files ran their own version file with `exec`. | Type names fall back safely and one document cannot fail the others. `exec` of a local file follows that file. |
| 46063110536 | Failed before scanning: GitHub's unauthenticated API rate limit. | The list is fetched with the job's token. |
| 46063849521 | Workflow-wide settings and unreferenced PowerShell files in packages were still scored. | Package mode covers them. |
| 46065152646 | No errors from either tool. | None before this run. Its scores are the same as the run on `main`, which ran the same code. |

The two BS-OB-001 false positives in the development sample were found after these runs. The rule was narrowed in [pull request 34](https://github.com/danielguillaumont/bomb-squad/pull/34) before the held-out run, so the development sample's figures are those of the earlier rule.

### After the held-out run

Run 46085706292 (2026-11-28, `main` at `1c829e374a24`, seed 2026) was the first with detonation of the benign packages and with version pairs. Its figures are not used. It showed two faults, fixed in the pull request that added this paragraph:

- **`prepare` scripts:** 22 of the 200 benign npm packages have one, and detonation ran none of them, because npm runs `prepare` for a local or git install, not for a package from the registry. Package mode had treated them as run on install. It no longer does. This changes Bomb Squad's scan after the held-out run, so the held-out and development figures above are those of the earlier code.
- **Entry points in the diff:** most new or changed PyPI entry points were workflows and git hooks shipped in sdists, which installing does not run. The diff's entry point threshold now counts only those that installing runs.

It also showed that 52 of the 195 PyPI detonations installed nothing: pip could not build the sdist without its build dependencies. The scores now count these, and the sandbox now installs the release's wheel when the sdist does not build ([pull request 44](https://github.com/danielguillaumont/bomb-squad/pull/44)). The run after both fixes, [46090723283](https://github.com/danielguillaumont/bomb-squad/actions/runs/46090723283), gave every one of the 800 packages the same Bomb Squad levels as this run.

**Correction:** earlier versions of this page and the README showed 79.0% for 90/114. The scorer rounded each rate to four decimals and then again to one, and 90/114 is 78.9%. The scorer now formats rates from their counts. Every other percentage on this page was checked against its counts.

## Runs

All six runs use `.github/workflows/benchmark.yml`, five from `main` and the first malicious detonation run from the branch of pull request 50, with the same pins:
- **GuardDog:** 3.2.0, with its dependencies as of 2026-11-20.
- **Malicious:** DataDog/malicious-software-packages-dataset at commit `72c723be547033c558244520524b117c8d71663b` (2026-11-05), 200 per ecosystem.
- **Benign:** `npm-high-impact` 1.13.0 and hugovk/top-pypi-packages at commit `29c0d4c38c28` (2026-11-01), from the top 1,000, 200 per ecosystem, releases as of 2026-11-05.
- **Kept:** each run's artifact holds package names, versions, rule IDs, levels and timings, not sample content. The detonation runs also keep detonation categories and counts. For each update, the updates runs keep the counts of entry points, the rule IDs and the signal names. The workflow keeps each artifact for 90 days.

| | Held-out sample | Development sample | Updates and detonation | Malicious detonation | OpenSSF reports | Second malicious detonation |
|---|---|---|---|---|---|---|
| Run | 46075004726, started 2026-11-27T22:11:06Z | 46066816294, started 2026-11-27T20:55:11Z | 46090723283, started 2026-11-28T00:59:03Z | 46112205761, started 2026-11-28T05:27:59Z | 46172764843, started 2026-11-28T17:52:43Z | 46178152143, started 2026-11-28T18:52:38Z |
| Bomb Squad | 2.0.1 at `45620136314441e1fa5f89c57c1e281a3fb760f8` | 2.0.0.dev0 at `63c102626739ad14f0e009c4fadcf065333e363b` | 2.0.1 at `ea87b2b785c2eec97195653f52a47777302d7038` | 2.0.1 at `5850c70ee26eee28550f33b859f23a3bcf0ad4e5` | 2.0.1 at `af44245942a7216a5c158e8518aba3f0401cc5eb` | 2.0.1 at `f1be2a28a79c09f07476fac39ec8087fb2ee1caf` |
| Seed | 2027, leaving out the packages of seed 2026 at 200 and at 5 | 2026 | 2026 | 2026 | 2026 | 2026 |
| Cutoff | 2026-11-27, the commit's date | 2026-11-27, the commit's date | 2026-11-27, the commit's date | 2026-11-28, the commit's date | 2026-11-28, the commit's date | 2026-11-28, the commit's date |
| Inputs | | | `version-pairs` on, `detonate` benign, 60 seconds each | `version-pairs` on, `detonate` all, 60 seconds each. The VM script installs PowerShell 7.6.10; the run records it as `/usr/bin/pwsh` | `version-pairs` on, `detonate` none, OpenSSF malicious-packages at `efc03f62e0d3b9bb0a9f1b4c76d24b7bab5ecd1b` | `version-pairs` on, `detonate` all, 60 seconds each, OpenSSF reports as in the previous column. It records PowerShell 7.6.10 |
