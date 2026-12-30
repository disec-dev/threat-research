# Starter Hunting Notes — Silver Fox / ValleyRAT BYOVD + Bare-IP RustDesk

1. **Do not rely on DNS or vendor domains**: Bare-IP self-hosted `hbbs`/`hbbr` bypasses DNS completely, and attackers move `hbbr` off `TCP/21117` onto arbitrary ports (`31117` in this capture).
2. **Never page the SOC on RMM presence alone**: Run your rules against `pcaps/benign-control.pcap` (`10.99.242.81` idle keepalive + `10.99.242.82` active standalone relay). Both hosts should yield **0 alerts and 0 incidents**.
3. **Why correlation across both orderings matters**: Long-lived RMM relay sessions often flush flow statistics minutes *after* an internal SMB `ADMIN$` `.sys`/`.dll` push completes—plus attackers frequently pivot `A -> B (ADMIN$) -> external RMM`. Reliable detection requires stateful bidirectional ordering and cross-host pivot linking alongside 2-byte TCP slicing resilience.
4. **Full write-up & defense-in-depth limits (incl. WDAC/HVCI driver blocklists)**: <https://disec.dev/en/research/blinded-edr-lolrmm-selfhosted-rustdesk-lateral-defense>
