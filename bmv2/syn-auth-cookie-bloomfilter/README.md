# SYN authentication with a cookie and Bloom filter (BMv2)

This experiment combines a SYN-ACK cookie challenge with the Bloom filter from [`syn-auth-reset-bloomfilter`](../syn-auth-reset-bloomfilter/). Its purpose is to delay whitelist insertion until the client returns a valid final ACK. The P4 switch handles the challenge and filter entirely in the data plane; no controller is required.

## Packet flow

For a new client tuple `(source IP, destination IP, destination TCP port, protocol)` targeting `h3` (`10.0.0.3`):

1. The first SYN finds unset filter bits. `s1` answers with a SYN-ACK whose sequence number is a cookie. It does **not** write the filter or forward that SYN to `h3`.
2. The client's pure ACK must acknowledge `cookie + 1`. An incorrect ACK is dropped. A correct ACK sets the two Bloom filter bits, then `s1` sends a RST to close the client-side connection.
3. The client starts a new TCP connection. Its SYN now matches the filter and is forwarded to `h3`. The new connection can complete normally.

The filter key excludes the client's TCP source port, so a retry using a new source port matches the same bits. Merely sending two SYNs does not set the filter: a valid cookie ACK is required between them.

The cookie generation and validation intentionally match [`syn-auth-cookie`](../syn-auth-cookie/) **before commit `2c41aaa`** for experimental comparison: fixed `TIMER_COUNT = 15`, fixed MSS encoding `1`, CRC16 of client source IP, source port, and time, and the historical `hash()` maximum written as `2^24`. In P4, `^` is bitwise XOR, so that expression evaluates to `26`, not `16,777,216`. This experiment preserves that weakness; it does not use the CRC32 and explicit maximum introduced by `2c41aaa`. Destination IP, destination port, and protocol are not part of the cookie hash, although they are part of the Bloom filter key.

## Run on the modern BMv2 VM

Use the VM and dependencies in the [SYN Cookie setup guide](../syn-cookie/docs/RUN_MODERN_BMV2.md#1-environment-and-prerequisites). From this directory, run:

```bash
cd ~/P4-implementations/bmv2/syn-auth-cookie-bloomfilter
sudo /home/p4/src/p4dev-python-venv/bin/python \
  /home/p4/src/p4dev-python-venv/bin/p4run --config p4app-modern.json
```

At `mininet>`, start a server and try the request twice:

```text
mininet> h3 python3 -m http.server 8080 &
mininet> h1 curl -v --max-time 10 http://10.0.0.3:8080/
mininet> h1 curl -v --max-time 10 http://10.0.0.3:8080/
```

Expected: the first request is reset after the cookie ACK; the second returns `HTTP/1.0 200 OK`. Run the single-SYN test twice from `h2`:

```text
mininet> h2 /home/p4/src/p4dev-python-venv/bin/python test_incomplete_syn.py
mininet> h2 /home/p4/src/p4dev-python-venv/bin/python test_incomplete_syn.py
```

Each attempt should receive a cookie SYN-ACK on `s1-eth2`, with no corresponding `h2:40001 -> h3:8080` SYN on `s1-eth3`. The `h2` kernel may emit a RST because Scapy did not open a TCP socket; that RST may be forwarded and is distinct from a server-facing SYN. Use live `tcpdump` or the generated `pcap/s1-eth*_*.pcap` files to inspect both interfaces.

## Comparison and limits

The challenge and reset/retry sequence is the same as `syn-auth-cookie`. The difference is whitelist storage: this example sets two 1-bit entries in a 4096-entry P4 register, keyed by source IP, destination IP, destination port, and protocol. `syn-auth-cookie` asks a controller to install exact-match source-IP entries. This Bloom filter can admit an unvalidated tuple through a false positive, and its entries do not expire while the switch runs. A validated tuple can also be used for later SYNs without another cookie challenge.

The inherited cookie has fixed parameters, no secret, and a very small historical hash range. A deliberately forged ACK may therefore pass validation without receiving the SYN-ACK. This is a functional comparison experiment, not a secure cookie implementation or a SYN-flood resistance benchmark.
