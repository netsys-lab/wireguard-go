# Puts the medians of a full run (first file) and a reference run with Scitra-TUN in the client
# (second file, its "client" rows become "scitra-client") side by side. Input: summary.tsv files of
# run_benchmarks.sh. Derived columns: wg_cost = cost of WireGuard against plain IP (throughput:
# change in percent, negative = lost; latency: added ms), vs_scitra_client = our translator against Scitra-TUN in the
# client (throughput: share reached; latency: added ms; cpu_ms_per_mbit: our CPU time as a share of
# Scitra-TUN's, over 100% = we need more). After cpu_ms_per_mbit comes the extra row
# cpu_translation_ms_per_mbit: the pure translation cost of our translator (client minus wg-plain,
# the same process with WireGuard only) against Scitra-TUN in the client, which translates without
# WireGuard (its cpu_ms_per_mbit is shown in column scitra-client).
BEGIN { FS = "\t" }
FNR == 1 { next }
FILENAME ~ /reference-client/ {
    if ($2 == "client" || $2 == "scitra-client-same-as") v[$1, "scitra-client"] = $3
    next
}
{
    # same-AS rows (run_benchmarks.sh --same-as) have their own metric names; their target
    # client-same-as is shown in column client.
    t = ($2 == "client-same-as") ? "client" : $2
    v[$1, t] = $3
    if (!($1 in seen)) { seen[$1] = 1; order[++n] = $1 }
}
function num(x) { return x != "" && x != "NA" }
function show(x) { return x == "" ? "NA" : x }
END {
    print "metric\tplain\twg-plain\tscitra\tclient\tscitra-client\twg_cost\tvs_scitra_client"
    for (i = 1; i <= n; i++) {
        m = order[i]
        lat = (m ~ /_ms$/)
        p = v[m, "plain"]; w = v[m, "wg-plain"]; c = v[m, "client"]; r = v[m, "scitra-client"]
        wc = "NA"; vs = "NA"
        if (num(p) && num(w)) {
            if (lat) wc = sprintf("+%.2f ms", w - p)
            else if (p > 0) wc = sprintf("%+.1f%%", (w / p - 1) * 100)
        }
        if (num(c) && num(r)) {
            if (lat) vs = sprintf("%+.2f ms", c - r)
            else if (r > 0) vs = sprintf("%.1f%%", c / r * 100)
        }
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m, show(p), show(w), show(v[m, "scitra"]),
            show(c), show(r), wc, vs
        if (m == "cpu_ms_per_mbit" && num(c) && num(w)) {
            t = c - w
            vs = (num(r) && r > 0) ? sprintf("%.1f%%", t / r * 100) : "NA"
            printf "cpu_translation_ms_per_mbit\tNA\tNA\tNA\t%.3f\t%s\tNA\t%s\n", t, show(r), vs
        }
    }
}
