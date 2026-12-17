# The #87 smoke-test script: one notice per TCP SYN that carries payload —
# the synthetic corpus's injected attack (`--data-in-syn`), matching the
# mmt-security rule 13 (datainSYN) the mmt-probe smoke cell proves.
module Mbench;

export {
    redef enum Notice::Type += { Tcp_Syn_With_Payload };
}

event tcp_packet(c: connection, is_orig: bool, flags: string, seq: count,
                 ack: count, len: count, payload: string) {
    if ( is_orig && flags == "S" && |payload| > 0 )
        NOTICE([$note=Tcp_Syn_With_Payload, $conn=c,
                $msg=fmt("TCP SYN with %d payload bytes", |payload|),
                $identifier=cat(c$id$orig_h, c$id$resp_h)]);
}
