# P5 layer rule (mmt-bench #88), l7-http: HTTP/1.1 request whose URI contains
# the fixed token mb5token (corpus constant LAYER_HTTP_TOKEN).
@load base/frameworks/notice
@load base/protocols/http

module P5Layers;

export {
	redef enum Notice::Type += { P5_L7_HTTP_URI_TOKEN };
}

const uri_token: string = "mb5token";

event http_request(c: connection, method: string, original_URI: string,
		unescaped_URI: string, version: string)
	{
	if ( method == "GET" && uri_token in original_URI )
		NOTICE([$note=P5_L7_HTTP_URI_TOKEN,
			$msg=fmt("HTTP/1.1 URI contains %s", uri_token),
			$conn=c]);
	}
