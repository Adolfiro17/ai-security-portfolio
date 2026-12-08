# Study notes: AI supply chain security

## One-paragraph summary

The AI supply chain adds model files and model hubs to the usual package problems. The same four questions apply to
every artefact: is this the name I meant, are these the bytes I reviewed, who vouches for them, and has anything changed
since? A pickle is code, a model card is a claim, and a version number is a label.

## What I proved in the lab

- A resolver that searches every index and takes the highest version will pick a public `99.0.0` over an internal `2.4.0`.
- Pinning a version is not pinning bytes. A republished package kept its version and changed its content.
- A model card is self-declared. Only a signature over the exact digest, from a key I trust, is provenance.
- Unpickling executes code. Safetensors-only is a policy; a pickle scanner is a backstop.
- A clean, signed, pinned package can still be vulnerable. Advisory scans must run on a schedule, not once.
- Real scanners disagree. modelscan skipped a raw pickle `.bin` that picklescan flagged. A skipped file is not a clean file.
- Eight controls, but only two carried a unique attack. The rest overlap, which is defence in depth.

## Commands I use

```bash
./start.sh                 # everything
./start.sh lab 3           # one challenge
./start.sh matrix          # remove one control at a time
./start.sh scan            # real scanners
```

## Open questions

- Which parts of this would survive a real registry with real signatures (Sigstore, SLSA provenance, in-toto)?
- How should a safetensors-only policy handle legitimate fine-tuning formats that still ship as pickle?
- What is the right cadence for re-scanning a lockfile against advisories?
