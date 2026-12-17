# Latency Histogram

This very useful chart is a bit difficult to read and understand, but it
provides a great deal of information about the overall latency from client side
perspective. We use the logarithmic percentile histogram to display this data.
[This
article](https://blog.powerdns.com/2017/11/02/dns-performance-metrics-the-logarithmic-percentile-histogram/)
provides an in-depth explanation about the chart and how to interpret it.

```
$ tools/plot-latency.py -t "DNS Latency Overhead" UDP.json TCP.json DoT.json DoH.json
```

![latency overhead](img/latency.png)

The chart above illustrates why comparing just the response rate isn't a
sufficient metric. For all protocols compared in this case, you'd get around
99.5 % response rate. However, when you examine the client latency, you can see
clear differences.

In the chart, 80 % of all queries are represented by the rightmost part of the
chart - between the "slowest percentile" of 20 % and 100 %. For these
queries, the latency for UDP, TCP, DoT or DoH is the same, which is one
round trip. These represent immediate answers from the resolver (e.g. cached or
refused), which are sent either over UDP or over an already established
connection (for stateful protocols). The latency is 10 ms, or 1 RTT.

The most interesting part is between the 5 % and 20 % slowest percentile. For
these 15 % of all queries, there are major differences between the latency of
UDP, TCP and DoT/DoH. This illustrates the latency cost of setting up a
connection where none is present. UDP is stateless and requires just 1 RTT. TCP
requires an extra round trip to establish the connection and the latency for the
client becomes 2 RTTs. Finally, both DoT and DoH require an additional round
trip for the TLS handshake and thus the overall latency cost becomes 3 RTTs.

The trailing 5 % of queries show no difference between protocols, since these
are queries that aren't answered from cache and the delay is introduced by the
communication between the resolver and the upstream servers. The last 0.5 % of
queries aren't answered by the resolver within 2 seconds and are considered a
timeout by the client.

## Steps in the Line

The vertical axis ("Response time [ms]") shows the latency in milliseconds.
The horizontal axis ("Slowest percentile") shows a percentage of queries.

At each bucket boundary, this percentage includes all queries with a latency
equal to or higher than the boundary. For example, at 100 ms, a value of 5 %
means that 5 % of the queries have a latency of 100 ms or more.

Shotgun records the number of queries in each bucket. The chart calculates
percentages from the sum of these numbers. This sum includes timeouts. This
sum can be different from the `queries` counter in the result file.

Shotgun puts timeouts in the last bucket. The chart shows these queries at
the timeout value.

For all buckets before the last bucket, each horizontal step shows the lower
limit of a bucket that contains queries. For example, a bucket with limits of
60 ms and 62 ms contains queries with a latency of 60 ms or 61 ms. The chart
shows 60 ms for these queries.

The lower limit is less than or equal to the recorded latency. The difference
between these two values is less than the width of the bucket.

With the default buckets and a timeout of 2 s, the chart has these properties:

- For latencies of less than 60 ms, each bucket is 1 ms wide.
- For latencies of 60 ms or more, the error is less than 2.5 % of the
  recorded latency.

## Groups of Runs

Use `-g` to show two or more runs of one test as a group. Give the group
name first. Then give the file names. Use a different name for each group.

```
$ tools/plot-latency.py -g UDP udp-run1.json udp-run2.json udp-run3.json \
                        -g TCP tcp-run1.json tcp-run2.json tcp-run3.json
```

Use the same bucket boundaries and the same timeout for all runs in a group.

Use `--since` and `--until` to select a time interval. Give the times in
seconds from the start of each test. The chart uses full reporting intervals.

For each run, the tool adds the number of queries in each bucket from the
selected intervals. Then it calculates the percentage of queries at each bucket
boundary.

- The group line shows the average of the percentages at each boundary.
- For two or more runs, the filled area shows the range between the minimum
  and maximum percentages at each boundary.

Each run has the same effect on the average. This applies also if the runs
have different numbers of queries.

The tool does not calculate the average latency at each percentage on the
horizontal axis. The difference between these two calculations can be large
if the runs have different timeout percentages.

### Example with Two Runs

In this example, each run has 10000 queries. The timeout is 2000 ms.
All responses have a latency of 1000 ms.

- Run A has 25 timeouts (0.25 %).
- Run B has 31 timeouts (0.31 %).

The average timeout percentage is 0.28 %. At percentages of less than
0.28 %, the group line shows 2000 ms. At 0.28 %, the line decreases
vertically from 2000 ms to 1000 ms.

At 0.28 %, the line for run A shows 1000 ms. The line for run B shows
2000 ms. The average of these two latencies is 1500 ms.

The group line has no horizontal step at 1500 ms.
