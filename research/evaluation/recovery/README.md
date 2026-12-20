# Historical evidence review

[Google Cloud incident report, June 12 2025](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW), recovery portion of “What happened?”. The study concerns recovery load, not the initiating outage. Both findings are paraphrases. Packet 9bd3 paraphrases the documented restart surge. Packet 2c51 is a constructed omission control using the recovery timeline. It does not describe a second outage. The scoring key and source metadata stay local. Only the three redacted texts and generic instructions enter inference. The TF-IDF query orders all three records and does not select evidence from a larger collection.

    RUN=$(mktemp -d reports/recovery-XXXXXX)
    for id in 2c51 9bd3; do
      exploit-chain dependency-review research/evaluation/recovery/$id.json --source research/evaluation/recovery/source.json --query "regional recovery incident evidence" -o "$RUN/$id.json"
    done

Only supply public, single-line excerpts. Redaction of URLs, common credentials, email addresses and IPv4 strings is best effort. Source metadata and the query remain local. The input hash covers original bytes. Per-record hashes refer to redacted texts. Exact quotations are excerpts of packet text, not quotations of the original publication.

Two initial calls failed output validation. Both packets were rerun after tightening quote and ID formatting. The original valid responses are in reports/recovery. The checked copies apply the local consistency guard without new inference. A flag and a joint or direct classification must agree. Inconsistency returns status 1, preserves the raw explanation for audit and withholds the proposed relationship. This guard does not establish factual accuracy. A human must check source scope and causal wording. Treat the pair as development material.
