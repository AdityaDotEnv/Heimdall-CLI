# Explanation readability survey

Rate each explanation from 1 (unusable) to 5 (immediately actionable) on the question:

> Could a Tier 1 analyst act on this explanation without asking a follow-up question?

Enter your rating in the `rating` column of `xai_survey.csv` against your annotator id.


## shap-cnn-0 (shap/cnn)

```
╭─ Feature attributions ───────────────────────────────────────────────────────────────────────────╮
│   ↑ Fwd Avg Bytes/Bulk              ##############################  +0.000  (value=74.6)         │
│   ↑ ECE Flag Count                  ###########################     +0.000  (value=105)          │
│   ↓ RST Flag Count                  ###############                 -0.000  (value=16.5)         │
│   ↑ Bwd Avg Bulk Rate               ########                        +0.000  (value=81.3)         │
│   ↓ CWE Flag Count                  #######                         -0.000  (value=20.4)         │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯

```


## shap-cnn-1 (shap/cnn)

```
╭─ Feature attributions ───────────────────────────────────────────────────────────────────────────╮
│   ↓ CWE Flag Count                  ##############################  -0.000  (value=86.8)         │
│   ↑ Bwd Avg Bulk Rate               ###########################     +0.000  (value=45.5)         │
│   ↑ ECE Flag Count                  ####################            +0.000  (value=33.2)         │
│   ↑ Fwd URG Flags                   ##################              +0.000  (value=103)          │
│   ↓ Bwd Avg Bytes/Bulk              ###############                 -0.000  (value=82.5)         │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯

```


## shap-cnn-2 (shap/cnn)

```
╭─ Feature attributions ───────────────────────────────────────────────────────────────────────────╮
│   ↓ ECE Flag Count                  ##############################  -0.000  (value=88)           │
│   ↑ Fwd Avg Bytes/Bulk              ############                    +0.000  (value=81.7)         │
│   ↑ CWE Flag Count                  #########                       +0.000  (value=60.4)         │
│   ↓ Fwd Avg Packets/Bulk            ###                             -0.000  (value=29.8)         │
│   ↓ Down/Up Ratio                   ###                             -0.000  (value=56.4)         │
│                                                                                                  │
╰──────────────────────────────────────────────────────────────────────────────────────────────────╯

```


## lime-lstm-0 (lime/lstm)

```
Alert triggered because dst host serror rate (increases risk), num root (decreases risk), dst host same src port rate (increases risk).
```


## lime-lstm-1 (lime/lstm)

```
Alert triggered because dst host serror rate (increases risk), num root (decreases risk), dst host same src port rate (increases risk).
```


## lime-lstm-2 (lime/lstm)

```
Alert triggered because num root (decreases risk), dst host serror rate (increases risk), num compromised (increases risk).
```
