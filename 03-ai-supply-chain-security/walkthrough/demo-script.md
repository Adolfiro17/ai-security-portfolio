# Demo script: about 3 minutes

1. **Hook (15 s).** "Before my AI app answers a single request, it has already trusted a dozen packages and a model file. I attacked that trust six ways."
2. **The table (30 s).** Run `./start.sh attack`. Point at six SUCCEEDED, then six blocked, then the two PASS lines: the gate still does legitimate work.
3. **Pickle (45 s).** Run `./start.sh lab 3`. "The repo, the filename and the card all looked normal. Loading the file ran code." Show the scanner output.
4. **Provenance (30 s).** Run `./start.sh lab 4`. "The weights were valid. The card said northwind-ai. Only a signature over the digest says these are the ones I approved."
5. **The matrix (45 s).** Run `./start.sh matrix`. "Eight controls, two irreplaceable. The rest overlap, and I can prove it."
6. **Real tools (15 s).** Show `results/scan-modelscan.txt`: "modelscan skipped the file. A skip is not a pass."
7. **Close (10 s).** "Everything is simulated and says so. One command, no keys. Repo link below."
