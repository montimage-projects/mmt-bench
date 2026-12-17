# P5 layer rule (mmt-bench #88), l4-udp: UDP to port 53535 with payload
# prefix P5UDPX: (corpus constants LAYER_UDP_PORT / LAYER_UDP_PREFIX).
# udp_contents is only raised when delivery is enabled: the redef below
# turns it on for originator packets of every UDP flow.
@load base/frameworks/notice

module P5Layers;

export {
	redef enum Notice::Type += { P5_L4_UDP_PREFIX };
}

const trigger_port: port = 53535/udp;
const trigger_prefix: string = "P5UDPX:";

redef udp_content_deliver_all_orig = T;

event udp_contents(u: connection, is_orig: bool, contents: string)
	{
	if ( u$id$resp_p == trigger_port && contents[0:|trigger_prefix|] == trigger_prefix )
		NOTICE([$note=P5_L4_UDP_PREFIX,
			$msg=fmt("UDP payload prefix on port %s", trigger_port),
			$conn=u]);
	}
