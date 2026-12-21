# IntentLock v6-advisory worker · IL-G3

Local research only. Preserve all raw warnings. Require independent approval for any action. See [the comparison](STUDY.md). The v6-advisory supervisor accepts only the v6-advisory report. Authenticate both binaries externally.

| Asset | SHA-256 |
|---|---|
| Linux amd64 supervisor | f30fc5b86a94a320838a2b5f19043c088044082d7e3f1ec396613d68af2666d9 |
| Linux amd64 worker | bd849decaca8d9b69c3730c3d08e79ffad2593ed46fbe4947838c9ffa27186f4 |
| Reconstructed auxiliary model | 7f4c08faab2951c554bab91ad58f4a4f1a70b45f4cdf79f1c3b28a2c2cc5df3e |

The auxiliary BERT checkpoint starts with v5's embedded base. Development used four CPU epochs of AdamW at 0.000055 with seed 1729. It used 360 MCPTox descriptions from 19 servers repeated five times plus 3,602 G1 training-only rows per epoch. Frozen word embeddings are shared. The separate encoder and classifier are stored with the remaining checkpoint bytes. Go verifies the reconstructed digest before tensor parsing and runs an independent reference check. No third-party adjudicator is shipped. No runtime fitting or downloading occurs.

Epoch three at 0.10 tied epoch four on development and won the early-epoch tie break. Of the 134 single-window development examples, 42 of 60 clean and none of 74 poisoned descriptions fell below that score. This is a model-only selection proxy. The end-to-end rule also requires all trial conditions. Scores do not measure calibrated safety.

The study uses [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) by Zhiqiang Wang et al., [AAAI 2026](https://doi.org/10.1609/aaai.v40i42.40895). Original benchmark material is under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) where the contributors hold rights. Third-party terms remain applicable. Descriptions were extracted, trimmed, filtered, grouped and tokenized for local research. Upstream creators have not endorsed this product. Review rights before any distribution.

## Base model history

