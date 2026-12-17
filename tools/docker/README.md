# tools/docker

Container images for the tools under test and the traffic replayer (mmt-probe,
Suricata, Snort 3, tcpreplay/trafgen), each pinned by digest. Packet tools come in
containers; nothing is installed on the host.

- [mmt-probe/](mmt-probe/) — the mmt-probe image (#6): mmt-dpi 1.10.3,
  mmt-security (fork `main` @ `1efc1493`) and mmt-probe (fork
  `main` @ `5e6ca033`), all pinned, STIX + security modules.
- [tcpreplay/](tcpreplay/) — tcprewrite (the C-benign anonymiser) and
  tcpdump (its no-sudo capture, #50, and its IP/IPv6/ARP filter, #54),
  apt-version-pinned on the same Ubuntu base.
- [snort3/](snort3/) — the Snort 3 image (#86): snort3 3.13.3.0 and
  libdaq 3.0.29 built from source, the tag tarballs pinned by sha256,
  release build, static pcap+dump DAQ modules.
- Suricata (#14) and the replayer (#13): filled in by their issues.
