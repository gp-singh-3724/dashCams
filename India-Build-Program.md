# Building the Dashcam Line in India

**Technology transfer program — planning dossier**

End-to-end plan to replicate a three-SKU connected dashcam product — hardware, firmware, edge AI, and cloud — with development, manufacture, and hosting inside India, assuming a fully cooperative Chinese counterpart.

| | |
|---|---|
| **Scope** | 3 SKUs (Front / Front+Rear / Front+Cabin) |
| **Horizon** | 26–30 months to mass production |
| **Investment** | ₹30–40 Cr (~$4M) |
| **Peak team** | 28–32 |
| **Workstreams** | 10 |
| **Decision gates** | G1–G5 |

> Published version: https://claude.ai/code/artifact/c5f5eac7-fb88-4d7a-9bbb-35ee334ab5d0

---

## 00 · The shape of it

A cooperative Chinese partner removes the hardest problem — you get schematics, firmware source, ISP tuning data, test specs, and engineers who have already solved the failure modes. It does not remove the other nine problems, and those are where the two and a half years go.

Be precise about what "developed in India" can mean. You can own the **schematic, PCB layout, mechanicals, firmware, AI models, cloud platform, test process, and manufacturing**. You cannot own the **SoC, image sensors, LTE module, DRAM, or NAND** — none are fabricated in India, and no Indian electronics company owns them either. That is not a compromise in your plan; it is the industry's baseline. Roughly 30–40% of unit value can be genuinely Indian, and that is a strong number for this category.

Two things must be *rebuilt* rather than transferred, because a Chinese-tuned version will underperform in India regardless of how good the transfer is: the **driver-monitoring and ADAS models**, and the **thermal design**.

### Key milestones

| | |
|---|---|
| **10** | Workstreams |
| **30–40%** | Achievable local value content |
| **M8** | First India-built unit |
| **M20** | Certified and piloting |

### ⚠ Read this before negotiating

Your counterpart's incentive is India market access they cannot get directly. Government and PSU procurement increasingly excludes Chinese-origin surveillance and telecom equipment, and **Press Note 3 (2020)** requires government approval for FDI from land-bordering countries — which makes a Chinese-equity JV slow, uncertain, and a permanent tender liability.

So structure this as a **licence plus royalty with zero Chinese equity**. You get the technology, they get a royalty stream and a market they are otherwise locked out of, and your cap table stays clean enough to bid on government business. This is your single biggest piece of negotiating leverage — use it.

---

## 01 · What actually transfers

Decompose "the product" into transferable assets before you negotiate. Ask for all of them by name — a vendor who hands you a BOM and a firmware binary has technically complied and given you nothing.

| Asset | What it is | Difficulty | If you don't get it |
|---|---|---|---|
| **Schematic & PCB** | Full CAD source (Altium/Cadence), not PDFs. Netlist, layer stack, impedance targets, DFM notes | Low | 12–18 month redesign from scratch |
| **BOM & AVL** | Every part with approved vendor list, second sources, and the reasons parts were chosen | Low | You re-qualify every component |
| **Mechanical CAD** | 3D models, 2D drawings, tolerance stack, material specs, existing mould data | Low | Full ID/ME redesign, new tooling |
| **Firmware source** | Application layer, build environment, toolchain, Git history, build scripts | Medium | The single biggest schedule risk |
| **SoC BSP licence** | Kernel, MPP media pipeline, NPU toolchain — comes from the *chip vendor*, not your partner | Medium | Nothing builds. Non-negotiable |
| **ISP tuning package** | Per-sensor image tuning: AE/AWB/gamma/NR/WDR curves. Weeks of specialist work per sensor | Medium | Video looks visibly worse. Underrated |
| **Protocol & command spec** | Their JT808/1078 extensions, SMS dictionary, alarm codes, config schema | Low | Months of packet reverse-engineering |
| **Test & QC package** | ICT/FCT specs, jig designs, calibration procedures, reliability test plan, acceptance criteria | Medium | You ship untested units and learn in the field |
| **AI models & training code** | DMS/ADAS weights, training pipeline, quantisation scripts | High | See below — you need to retrain anyway |
| **Server reference** | Their 808/1078 server implementation as a conformance oracle | Medium | Slower platform bring-up, not fatal |

### The two things you cannot import

**The AI models.** Their DMS is trained on Chinese drivers in Chinese cabs. Indian conditions differ on every axis that matters: facial and skin-tone distribution, turbans and beards, the near-universal presence of sun-visor cloth and dashboard shrines, cabin geometry in Tata and Ashok Leyland trucks versus Chinese ones, and much higher ambient dust. Expect their model to drop 15–30 percentage points of accuracy in Indian cabins. You will collect Indian data and retrain — treat their weights as a warm start, not a product.

**The thermal design.** A windshield-mounted unit on a parked truck in Nagpur or Jodhpur in May sits in 75–85 °C ambient behind glass, hotter and for longer than most of China. Their enclosure was validated to a different envelope. Re-run the thermal simulation and re-validate at +85 °C — and settle the temperature contradiction in the requirement documents in favour of +85 °C while you are at it.

---

## 02 · Deal and IP structure

Get this wrong and every workstream below inherits the damage. Settle it before a single engineer is hired.

| Structure | What it gives you | Cost | Verdict |
|---|---|---|---|
| Distribution + rebrand | Product to sell, no technology | Inventory only | Fine as a bridge, not this program |
| **Licence + royalty** ✅ | Full design package, right to manufacture in India, no Chinese equity | $150k–800k up front + 2–5% or $2–5/unit | **The right structure.** Clean cap table, tender-eligible |
| Equity JV | Deeper commitment, shared upside | Equity + approval risk | Press Note 3 approval; permanent tender liability |
| Outright IP purchase | Full ownership, no royalty | $2M+ | Only worth it above ~200k units/year |

### Clauses that decide whether this works

- **Territory and exclusivity** — exclusive manufacture and sale rights for India, ideally SAARC. Include a clause preventing them from supplying competing Indian brands directly.
- **Improvement flow-back, both directions** — their future firmware and hardware revisions flow to you for the licence term. Your India-specific improvements (thermal, AI, platform) stay yours.
- **Engineer secondment** — a named number of person-weeks of their engineers in India, and reciprocal access for your team in Shenzhen. Put the count in the contract: **16–24 person-weeks over the first year** is realistic. This is the highest-value line item in the whole agreement and the first thing that gets quietly dropped.
- **Source escrow with release triggers** — insolvency, EOL notice, sustained support failure, or acquisition by a competitor.
- **Open-source disclosure and indemnity** — a complete third-party component manifest with licences. Chinese firmware in this category routinely ships Linux, BusyBox, FFmpeg, and x264 out of GPL compliance. You cannot inherit that quietly with your name on the product.
- **No hardcoded endpoints** — no fallback server, no phone-home, no debug interfaces, right of rejection on packet-capture evidence.
- **Term and survivability** — minimum 7 years, with perpetual rights to designs already transferred if the agreement ends.

> **Sequencing:** Negotiate the **SoC vendor BSP licence in parallel**, directly with Rockchip / SigmaStar / Ambarella. It is a separate agreement, it needs a volume commitment, and it is a common three-month surprise delay. Start it the same week you start the main negotiation.

---

## 03 · The ten workstreams

Each runs semi-independently with its own lead. Durations assume the transfer package arrives on time; slippage in WS-01 or WS-03 cascades into everything downstream.

### WS-01 · Hardware design transfer
`M2–M12` · 2 hardware EE · **Critical path**

- **China provides:** Altium source, layer stack, BOM/AVL, DFM report, design review walkthrough, errata list from field returns
- **India does:** Rebuild the design in your own CAD environment, re-source every part against Indian availability, redo the thermal simulation for +85 °C, respin the PCB, bring up three board revisions
- **Deliverables:** India-controlled design database, EVT boards, thermal report, DFM sign-off with your EMS
- **Watch-outs:**
  - Parts on their AVL with 40-week India lead times
  - Undocumented rework wires on production boards
  - "Latest" files that are two revisions behind what they actually ship

### WS-02 · Mechanical, tooling & industrial design
`M4–M16` · 1 ME + ID contract

- **China provides:** 3D/2D CAD, tolerance stack, material specs, existing mould drawings, IP67 seal design for the rear camera
- **India does:** Adapt for Indian moulders, revalidate the thermal path (heatsink, vent, potting), source or cut new tooling, qualify the IP67 seal, design bracket variants for Indian truck and bus windshields
- **Deliverables:** Production tooling (~8 tools per SKU family), first-shot samples, IP67 qualification report
- **Watch-outs:**
  - Tooling is 4–6 months lead time — start early or it becomes the critical path
  - Chinese moulders may hold the existing tools; buying and shipping them is often cheaper than cutting new
  - Indian windshield rake angles differ from Chinese fleet norms

### WS-03 · Firmware & embedded software
`M2–M22` · 4 firmware · **Critical path**

- **China provides:** Full application source, build environment as a container image, toolchain, Git history, architecture walkthrough, seconded engineer for bring-up
- **India does:** Take ownership of the build, strip hardcoded endpoints and debug services, implement TLS where possible, rebuild the OTA system against your infrastructure, harden power management for parking mode, add Indian-market features
- **Deliverables:** Reproducible build pipeline, signed firmware, staged OTA with rollback, security audit clearance
- **Watch-outs:**
  - Chinese-language comments and identifiers throughout — budget translation time, don't machine-translate the code
  - Build environments that only work on one engineer's machine. Demand a container image, not a wiki page
  - Hardcoded credentials and telnet backdoors are the norm, not the exception. Audit before you ship, not after

### WS-04 · Edge AI — DMS and ADAS
`M4–M26` · 2 AI/CV + annotators · **Rebuild, not transfer**

- **China provides:** Model architecture, training pipeline, quantisation and deployment scripts, alert-logic thresholds, their evaluation methodology
- **India does:** Collect an Indian dataset — target **200–400 hours** of cabin video across truck, bus, and taxi cabins, day and night, spanning driver demographics. Annotate, retrain, quantise for the NPU, tune false-positive rates against real fleet feedback
- **Deliverables:** India-tuned DMS models, an evaluation set you own, a retraining loop fed by field data
- **Watch-outs:**
  - Data collection needs driver consent and a DPDP-compliant basis from day one — retrofitting consent is not possible
  - False positives destroy adoption faster than missed detections. Tune for precision first
  - This is also your **only real technical moat**. Everything else is licensed; the India-tuned model is yours

### WS-05 · Cloud platform, India-hosted
`M0–M26` · 4 backend + 1 media + 2 FE + 1 mobile + 1 DevOps · **Starts day one**

- **China provides:** Protocol extensions, command dictionary, a reference server for conformance testing, their player SDK
- **India does:** Build the JT808 gateway, the JT1078 media gateway, event and alarm processing, storage tiering, web console, mobile apps. Host on Indian infrastructure with an M2M private APN so devices never touch the public internet
- **Deliverables:** Production platform on Indian infrastructure, CERT-In compliant logging, MeitY-empanelled hosting path for government tenders
- **Watch-outs:**
  - The 1078 → WebRTC media gateway is specialist work. Ship HTTP-FLV first, add WebRTC once load is understood
  - Telco M2M private APN is a 2–4 month procurement. Start it in month one
  - Design a protocol abstraction layer so AIS-140 devices can join later without a platform rewrite

### WS-06 · Manufacturing & industrialisation
`M6–M28` · 1 NPI + 1 test eng

- **China provides:** Production process documentation, jig designs, ICT/FCT test specs, line layout, yield history and their top failure modes
- **India does:** Select and qualify an EMS partner, build test jigs, set up camera focus and calibration stations, define the burn-in process, run EVT/DVT/PVT builds, drive first-pass yield above 97%
- **Deliverables:** Qualified line, test coverage, traceability by IMEI, PVT of ~500 units, MP readiness
- **Watch-outs:**
  - Camera focus and calibration is the slowest station and the most common yield problem. Over-invest in that jig
  - Candidate EMS partners: Syrma SGS, Kaynes, VVDN, Dixon, Sahasra, Centum. Pick on camera-module experience, not on price
  - Set the IMEI provisioning and key-injection process before PVT, not after

### WS-07 · Supply chain & component localisation
`M3–M30` · 1 sourcing lead

- **China provides:** Vendor introductions, negotiated pricing tiers, second-source qualifications
- **India does:** Import silicon and modules; localise PCB, plastics, brackets, cable harness, packaging, and all assembly. Model duty and HSN classification, set up bonded warehousing, build 16–20 weeks of buffer on long-lead parts
- **Deliverables:** Dual-sourced BOM, landed-cost model, 30–40% local value content, PMP-aligned duty position
- **Watch-outs:**
  - Get HSN classification opinion in writing early — it materially changes landed cost
  - Duty structure rewards importing components over populated PCBA. Design the import plan around that
  - LTE module allocation is the usual shortage. Lock a supply agreement, not a purchase order

### WS-08 · Certification & regulatory
`M8–M22` · 1 compliance lead + consultant · **Long lead**

- **China provides:** Existing CE/FCC/CCC reports and test data, which reduce but do not replace Indian testing
- **India does:** File and clear every Indian approval. Sequence: pre-compliance in your own lab, then formal testing, then filing

**Required approvals:**

- **TEC MTCTE** — mandatory for the 4G radio. 3–6 months, ₹8–15L per model. Using a TEC-approved LTE module removes most of the scope
- **WPC ETA** — the 2.4 GHz WiFi, self-declaration route
- **BIS / CRS** — camera and adapter safety, IS 13252 Part 1
- **AIS-004 Part 3** — automotive EMC, at ARAI or ICAT
- **MeitY / STQC Essential Requirements** for surveillance cameras — applicability to vehicle dashcams is genuinely unsettled. Get a written opinion early
- **AIS-140** — only if you build the VLTD-plus-panic-button variant. Separate device class, separate certification, separate state backend integration
- **DoT M2M registration** for the SIM estate

**Watch-out:** Certification is the most common cause of a six-month slip, because teams start it after DVT instead of during. Book lab slots before you need them; TEC-designated labs run months of backlog.

### WS-09 · Quality, reliability & test infrastructure
`M4–M24` · 2 QA/reliability

- **China provides:** Their reliability test plan, acceptance criteria, MTBF data, field failure Pareto
- **India does:** Build the lab, run the qualification campaign, and add India-specific tests their plan does not cover

**Build in-house:** thermal chamber −40 to +150 °C · humidity and thermal shock · ISO 7637 transient/load-dump generator · image-quality lab (charts, light box, illuminants) · 4G shielded box with attenuator · bench (scopes, logic analysers, rework)

**Outsource initially:** vibration and mechanical shock · formal EMC chamber · GNSS simulator · salt spray and IP67 formal testing · X-ray inspection for BGA

**India-specific tests to add:** **85 °C soak for 4 hours with both channels recording** — this single test predicts most Indian field failures. Add SD card endurance to 5,000 write hours, dust ingress on Indian road profiles, and a real-road vibration profile captured from Indian highways rather than a generic standard.

### WS-10 · Field operations & service network
`M14–M30` · Ops lead + regional techs · **The real differentiator**

- **China provides:** Installation guides, service manuals, diagnostic tools, spares list
- **India does:** Build an installer network across your target corridors, train them, create an installation-verification app that proves camera aim and connectivity before the technician leaves, set up an RMA flow and spares depots
- **Deliverables:** Installer coverage in target states, sub-48-hour RMA turnaround, installation quality above 95% first-time-right
- **Watch-outs:**
  - Bad installation causes more "product failures" than the product does. Photo-verified installation checklists are not optional
  - Driver tampering — lens covered, unit unplugged, SD removed — needs both alarms and an ops process to act on them
  - Cabin cameras attract union resistance. Plan the change management alongside the rollout, not after it

---

## 04 · Timeline and decision gates

Thirty months from term sheet to volume production. The platform starts at month zero and is deliberately decoupled from hardware — it must be running against Chinese-built samples long before an India-built board exists.

```
                     M0    M3    M6    M9   M12   M15   M18   M21   M24   M27   M30
                     |     |     |     |     |     |     |     |     |     |     |
Deal & BSP licence   ████████████
WS-05 Platform       ████████████████████████████████████████████████████████
WS-01 Hardware             ██████████████████████████████████
WS-03 Firmware             ████████████████████████████████████████████████████
WS-02 Tooling                    ██████████████████████████████████████
WS-04 Edge AI                    ████████████████████████████████████████████████████████
WS-09 Test lab                   ██████████████████████████████████████████████████
WS-07 Supply chain          ░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░
WS-06 Manufacturing                    ████████████████████████████████████████████████
WS-08 Certification                          ████████████████████████████████
WS-10 Field ops                                          ░░░░░░░░░░░░░░░░░░░░░░░░░░░░
Pilot → ramp                                                   ████████████████████████

                     G1↑        G2↑              G3↑        G4↑        G5↑
                     M3         M8               M14        M20        M26

  ████ Development     ░░░░ Continuous / ramping
```

### Decision gates

**G1 · M3 — Transfer complete and inventoried**
Agreement signed, SoC BSP licensed, complete design package received and audited against the asset list in section 01. Nothing missing, nothing two revisions stale. **Do not hire the hardware team before this gate clears.**

**G2 · M8 — India-built EVT unit works end to end**
A board built to your design database boots, records both channels, holds a JT808 session with your Indian gateway, and streams live video to your own console. This is the proof that the transfer was real.

**G3 · M14 — DVT passes environmental qualification**
Full reliability campaign clear, including the 85 °C dual-channel soak. Tooling cut, first shots approved. Certification filings submitted. Design frozen.

**G4 · M20 — Certified, PVT built, pilot running**
TEC, BIS, WPC and EMC approvals in hand. 500 PVT units built at target yield. 50-vehicle pilot live across at least two states, through one Indian summer. India-tuned DMS beating the transferred baseline on your own evaluation set.

**G5 · M26 — Mass production ramp**
First-pass yield above 97%, projected annual field failure below 2%, installer network live in target corridors, platform holding target device count with headroom. Commercial launch.

> **⚠ Schedule reality:** The three things that actually slip are **certification** (started too late), **tooling** (ordered too late), and **firmware ownership** (underestimated because "we have the source"). Having source is not having understanding; budget three to four months before your team can confidently modify their firmware, and put a seconded Chinese engineer in your office for the first eight weeks of it.

---

## 05 · Team and hiring sequence

Hire against gates, not against the org chart. Roughly 28–32 people at peak, reached in three waves.

| Role | Peak | Hire by | ₹L/yr each | Notes |
|---|---|---|---|---|
| Program director | 1 | M0 | 45–60 | Hardware NPI background. Hire first |
| Backend / platform | 4 | M0–M4 | 22–32 | Gateways, ingest, APIs |
| Video / streaming engineer | 1 | M2 | 40–65 | Specialist. OTT, VC or VMS background |
| Firmware / embedded Linux | 4 | M2–M8 | 25–38 | At least one with SoC BSP experience |
| Hardware EE | 2 | M3 | 22–35 | After G1 clears, not before |
| Mechanical / ID | 1 + contract | M4 | 15–25 | Tooling experience essential |
| AI / computer vision | 2 | M4 | 30–45 | Edge quantisation, not just training |
| Frontend | 2 | M2 | 18–26 | Map-heavy, real-time UI |
| Mobile | 1 | M6 | 18–26 | Flutter, driver + manager apps |
| DevOps / SRE | 1 | M2 | 24–34 | India hosting, CERT-In logging |
| NPI / test engineering | 2 | M6 | 18–28 | Jigs, yield, EMS interface |
| QA / reliability | 2 | M5 | 14–22 | Runs the lab |
| Compliance / regulatory | 1 | M6 | 18–28 | Plus an external consultant |
| Sourcing / supply chain | 1 | M4 | 18–28 | Electronics import experience |
| Data annotation | 3–5 | M8 | 4–7 | In-house beats vendors for cabin video |
| Field ops / installers | Scales | M14 | — | Mostly partner network |

The two hires that most determine the outcome are the **program director** — someone who has shipped physical electronics at volume, not a software leader learning hardware — and the **firmware lead**, who has to absorb another company's codebase and take real ownership of it. Overpay for both.

---

## 06 · Budget

Planning estimates for a 30-month program to mass production. Ranges are wide because the transfer fee and tooling position are negotiable and the lab can be owned or rented.

### One-time and capital

| Item | Low (₹Cr) | High (₹Cr) | Note |
|---|---:|---:|---|
| Technology transfer fee | 1.3 | 7.0 | Plus 2–5% ongoing royalty |
| SoC BSP licence & toolchain | 0.2 | 0.6 | Often waived on volume commitment |
| Test & reliability lab | 1.0 | 3.0 | Low end outsources vibration, EMC, GNSS sim |
| Injection tooling, 3 SKU families | 1.2 | 1.8 | Buying existing Chinese tools can halve this |
| Test jigs & calibration stations | 0.8 | 1.2 | Camera focus jig is the expensive one |
| Prototype builds, EVT–DVT–PVT | 1.0 | 1.8 | 3 board spins + 500 PVT units |
| Certification & regulatory | 0.8 | 1.5 | All three SKUs, all approvals |
| Legal, IP, travel, secondment | 0.8 | 1.5 | Includes China trips and hosting their engineers |
| First production working capital | 3.0 | 4.0 | ~5,000 units of inventory |
| **Subtotal** | **10.1** | **22.4** | |

### Operating, 30 months

| Item | Low (₹Cr) | High (₹Cr) | Note |
|---|---:|---:|---|
| Team, fully loaded | 14.0 | 20.0 | Ramping from 6 to ~30 people |
| Cloud & infrastructure | 0.8 | 1.8 | Rises steeply once video volume starts |
| M2M connectivity & private APN | 0.3 | 0.8 | Setup plus pilot-fleet data |
| Facilities & general | 1.2 | 2.0 | Office, lab space, utilities |
| Pilot fleet & field trials | 0.4 | 0.8 | 50 vehicles, 2 states, one summer |
| **Subtotal** | **16.7** | **25.4** | |

| | |
|---|---|
| **Lean case** | ₹27 Cr |
| **Full case** | ₹48 Cr |
| **Realistic plan** | **₹30–40 Cr** |
| **In USD** | ~$4M |

Two levers move this the most. **Buying the existing Chinese tooling** instead of cutting new saves ₹60–90L and three months. **Renting lab capacity** from ERTL, ARAI, or a commercial test house instead of building your own saves ₹1.5–2 Cr up front but costs you iteration speed — which matters most in exactly the phase where you need it. Own the thermal chamber and the image-quality bench; rent everything else.

Worth checking against this budget: **PLI for Telecom & Networking Products**, the **SPECS** scheme, **EMC 2.0** cluster benefits, and state electronics policies in Tamil Nadu, Karnataka, Uttar Pradesh and Gujarat. Capital subsidy on tooling and lab equipment is commonly available and rarely claimed by first-time applicants.

---

## 07 · What "made in India" honestly means here

Indicative BOM for the two-channel 4G AI variant. Useful for setting expectations with investors, tender officers, and yourself.

| Component | USD | India-sourceable? |
|---|---:|---|
| SoC with NPU | 8–12 | ❌ No domestic fab |
| LTE module | 12–18 | ❌ Imported; some local assembly emerging |
| DRAM + NAND | 5–7 | ❌ |
| Image sensors ×2 | 6–10 | ❌ |
| PMIC, supercap, passives | 4–6 | ◐ Passives yes, PMIC no |
| Mic, speaker, codec, IMU | 2 | ◐ |
| PCB, 6–8 layer | 3–5 | ✅ Indian HDI capacity exists |
| Plastics, lens holder, bracket | 5–8 | ✅ |
| Cable harness & connectors | 3–5 | ✅ |
| Packaging & literature | 1.5 | ✅ |
| SMT, assembly, test, labour | 5–8 | ✅ |
| **Total ex-factory** | **55–85** | Local content **28–38%** |

That 28–38% is a real, defensible number — comparable to Indian mobile-phone assembly in its early years, and enough to qualify under most public-procurement local-content thresholds. Claiming more than that would not survive an audit.

The percentage rises over time in one place only: as Indian OSAT and component ecosystems mature, passives and eventually PMICs localise. The SoC, sensors, and radio will not, and no plan should depend on them doing so.

---

## 08 · Risk register

Ranked by expected damage, not by probability alone.

| Risk | Severity | Mitigation |
|---|---|---|
| Transfer package is incomplete or stale | **Critical** | Asset-by-asset acceptance checklist at G1. Hold 30–40% of the transfer fee against verified receipt. Do not hire against a package you have not audited |
| Thermal failure in Indian summer | **Critical** | Redesign thermal path for +85 °C. Make the 4-hour dual-channel soak a G3 gate criterion. Run the pilot through a real summer before ramp |
| Firmware ownership never actually transfers | **Critical** | Contract a specific number of secondment weeks. Require reproducible container builds. Gate G2 on your team modifying their firmware unaided |
| Certification slips 4–6 months | High | Start at M8, not after DVT. Book lab slots early. Use a TEC-approved LTE module to shrink scope |
| Hardcoded endpoints breach the India-hosting commitment | High | 72-hour packet capture on every sample and every firmware build, as a permanent CI step. Contractual right of rejection. Private M2M APN as the structural backstop |
| DMS accuracy collapses in Indian cabins | High | Treat as a rebuild from month four. Budget 200–400 hours of Indian data. Tune for precision over recall |
| Geopolitical disruption of the relationship | High | Source escrow with clear triggers. Perpetual rights to transferred designs. Second-source every critical part outside China where possible |
| Tooling lead time becomes the critical path | High | Order at M6 against a soft-frozen design. Evaluate buying existing Chinese tools |
| SD card failures in the field | High | High-endurance cards only. Promote SD health reporting from "future enhancement" to mandatory. Budget replacement into COGS |
| GPL exposure inherited from their firmware | Medium | Full component manifest and indemnity in the contract. Independent licence audit before first shipment |
| Parking mode drains vehicle batteries | Medium | Specify low-voltage cutoff and sleep-current ceiling. Validate on the pilot fleet over long idle periods |
| Installation quality drags product reputation | Medium | Photo-verified installation app. Certify installers. Measure first-time-right and act on it |
| Driver and union resistance to cabin cameras | Medium | Privacy toggle as a shipped feature. Driver-facing app showing drivers their own scores. Consent-first data practice |

---

## 09 · The first 90 days

Nothing here needs the deal to be signed, and most of it strengthens your position in the negotiation.

### Weeks 1–4

- [ ] Fix the three requirement documents — resolve the +70 / +85 °C contradiction, add the DMS alert list with accuracy targets, add certification requirements, add the power budget, add the seven hosting and security clauses, add commercial terms
- [ ] Draft the **asset-by-asset transfer checklist** from section 01 and make it a contractual annexure. This document is what turns "full support" into something enforceable
- [ ] Open the SoC vendor conversation for the BSP licence, in parallel and independently
- [ ] Start the telco M2M private APN procurement — Jio, Airtel and Vi, all three

### Weeks 5–8

- [ ] Hire the **program director** and the first two **backend engineers**
- [ ] Stand up a JT808 gateway on Indian infrastructure and get real packets from Chinese-built samples flowing into it. You will learn more about their protocol deviations in one week of this than from any specification
- [ ] Run the **72-hour packet-capture audit** on every candidate sample. Findings here are negotiating leverage as well as engineering data
- [ ] Engage a regulatory consultant for a written opinion on MeitY/STQC applicability and HSN classification

### Weeks 9–12

- [ ] Close the licence agreement with the transfer checklist annexed and 30–40% of the fee held against verified delivery
- [ ] Shortlist three EMS partners and visit their lines. Choose on camera-module experience
- [ ] Specify the test lab and get quotes; place the long-lead orders (thermal chamber first)
- [ ] Begin the Indian DMS data-collection plan — consent framework, vehicle access, annotation tooling. This has the longest lead time of anything in WS-04 and is routinely started a year late
- [ ] Apply to the relevant PLI / SPECS / state incentive schemes

> **The one thing to get right:** Everything in this program hinges on **G1**. A transfer that arrives complete, current, and accompanied by engineers who will sit in your office turns a 30-month program into a 24-month one. A transfer that arrives as a folder of PDFs and a firmware binary turns it into a from-scratch development project wearing a licence agreement.
>
> Spend the negotiation on the checklist and the secondment weeks, not on the royalty rate.

---

*Figures are planning estimates for scoping and internal decision-making, not quotations. Regulatory requirements — particularly MeitY/STQC applicability to vehicle dashcams, DPDP transfer rules, and HSN classification — are unsettled or evolving and should be confirmed with Indian counsel and a certification consultant before any commitment is made.*
