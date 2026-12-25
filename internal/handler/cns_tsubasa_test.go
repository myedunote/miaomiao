package handler

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser"
	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

func TestParseAndRoundTripCNSURI(t *testing.T) {
	uri := "cns://secret@127.0.0.1:23333?key=Meng&flag=httpUDP&udp=1&host=camouflage.example#CNS-Node"
	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(cns) 失败: %v", err)
	}
	if node["type"] != "cns" || node["name"] != "CNS-Node" || node["server"] != "127.0.0.1" || node["port"] != 23333 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "secret" || node["key"] != "Meng" || node["flag"] != "httpUDP" || node["udp"] != true {
		t.Fatalf("协议字段不匹配: %#v", node)
	}
	headers, ok := node["headers"].(map[string]any)
	if !ok || headers["Host"] != "camouflage.example" {
		t.Fatalf("headers 字段不匹配: %#v", node["headers"])
	}

	encoded, err := encodeCNSURI(node)
	if err != nil {
		t.Fatalf("encodeCNSURI 失败: %v", err)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 cns URI 失败 (%s): %v", encoded, err)
	}
	if back["server"] != node["server"] || back["port"] != node["port"] || back["password"] != node["password"] || back["key"] != node["key"] || back["flag"] != node["flag"] || back["udp"] != node["udp"] {
		t.Fatalf("往返结果不一致: orig=%#v back=%#v", node, back)
	}
}

func TestParseAndRoundTripTsubasaStandardURI(t *testing.T) {
	uri := "tsubasa://p%40ss@1.2.3.4:443?transport=tcp&obfs=tls&sni=www.bing.com#Tokyo"
	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(tsubasa) 失败: %v", err)
	}
	if node["type"] != "tsubasa" || node["name"] != "Tokyo" || node["server"] != "1.2.3.4" || node["port"] != 443 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "p@ss" || node["transport"] != "tcp" || node["obfs"] != true || node["obfs-prefix"] != "tls" || node["sni"] != "www.bing.com" {
		t.Fatalf("协议字段不匹配: %#v", node)
	}

	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI 失败: %v", err)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 tsubasa URI 失败 (%s): %v", encoded, err)
	}
	if back["password"] != "p@ss" || back["transport"] != "tcp" || back["obfs"] != true || back["sni"] != "www.bing.com" {
		t.Fatalf("往返结果不一致: %#v", back)
	}
}

func TestParseAndRoundTripTsubasaImportV1URI(t *testing.T) {
	rawJSON := `{"v":1,"name":"tsubasa-jp","servers":["203.0.113.10:30000"],"password":"my-secret","fec":true,"obfs":true,"paths":4,"portRange":"30000-50000","portHopSeconds":30}`
	uri := "tsubasa://import/v1/" + base64.RawURLEncoding.EncodeToString([]byte(rawJSON))

	node, err := ParseProxyURL(uri)
	if err != nil {
		t.Fatalf("ParseProxyURL(tsubasa import/v1) 失败: %v", err)
	}
	if node["type"] != "tsubasa" || node["name"] != "tsubasa-jp" || node["server"] != "203.0.113.10" || node["port"] != 30000 {
		t.Fatalf("基础字段不匹配: %#v", node)
	}
	if node["password"] != "my-secret" || node["fec"] != true || node["obfs"] != true || node["paths"] != 4 || node["port-range"] != "30000-50000" || node["port-hop"] != 30 {
		t.Fatalf("import/v1 字段不匹配: %#v", node)
	}

	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI(import/v1) 失败: %v", err)
	}
	if !strings.HasPrefix(encoded, "tsubasa://import/v1/") {
		t.Fatalf("含跳跃参数的节点应导出为 tsubasa://import/v1/，got=%s", encoded)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析 import/v1 失败: %v", err)
	}
	if back["port-range"] != "30000-50000" || back["port-hop"] != 30 || back["paths"] != 4 || back["fec"] != true {
		t.Fatalf("import/v1 往返不一致: %#v", back)
	}
}

// install.sh 导出的 YAML 节点用 mihomo 的 port-hop 字段名；导出给 NekoBox 时必须映射为 portHopSeconds。
func TestEncodeTsubasaURIMihomoYAMLPortHop(t *testing.T) {
	node := map[string]any{
		"name": "tsubasa", "type": "tsubasa", "server": "203.0.113.10", "port": 30000,
		"password": "pw", "udp": true, "fec": true, "obfs": true, "paths": 4,
		"port-range": "30000-30063", "port-hop": 30,
	}
	encoded, err := encodeTsubasaURI(node)
	if err != nil {
		t.Fatalf("encodeTsubasaURI 失败: %v", err)
	}
	if !strings.HasPrefix(encoded, "tsubasa://import/v1/") {
		t.Fatalf("期望 import/v1，got=%s", encoded)
	}
	raw, err := decodeBase64Flexible(strings.TrimPrefix(encoded, "tsubasa://import/v1/"))
	if err != nil {
		t.Fatalf("解码 import/v1 失败: %v", err)
	}
	var payload tsubasaImportV1Payload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("解析 import/v1 JSON 失败: %v (%s)", err, raw)
	}
	if payload.PortHopSeconds != 30 || payload.PortRange != "30000-30063" || payload.Paths != 4 || payload.FEC == nil || !*payload.FEC || payload.Obfs == nil || !*payload.Obfs {
		t.Fatalf("import/v1 载荷不完整: %s", raw)
	}
}

// cns:// 多 header 必须按 NekoBox HttpPatch.parseHeaders 能识别的 "Key: Value" 行文本编码，同时仍能解析 JSON 旧格式。
func TestEncodeCNSHeadersLineFormat(t *testing.T) {
	node := map[string]any{
		"name": "cns", "type": "cns", "server": "203.0.113.10", "port": 23333,
		"password": "pw", "key": "Meng", "flag": "httpUDP", "udp": true,
		"headers": map[string]any{"Host": "m.baidu.com", "X-Alpha": "1"},
	}
	encoded, err := encodeCNSURI(node)
	if err != nil {
		t.Fatalf("encodeCNSURI 失败: %v", err)
	}
	u, err := url.Parse(encoded)
	if err != nil {
		t.Fatalf("解析编码结果失败: %v", err)
	}
	rawHeaders := u.Query().Get("headers")
	if rawHeaders != "Host: m.baidu.com\nX-Alpha: 1" {
		t.Fatalf("headers 应为按行文本，got=%q (uri=%s)", rawHeaders, encoded)
	}
	back, err := ParseProxyURL(encoded)
	if err != nil {
		t.Fatalf("往返解析失败 (%s): %v", encoded, err)
	}
	headers := back["headers"].(map[string]any)
	if headers["Host"] != "m.baidu.com" || headers["X-Alpha"] != "1" {
		t.Fatalf("headers 往返不一致: %#v", headers)
	}

	legacy := "cns://pw@203.0.113.10:23333?headers=" + url.QueryEscape(`{"Host":"m.baidu.com","X-Alpha":"1"}`)
	legacyNode, err := ParseProxyURL(legacy)
	if err != nil {
		t.Fatalf("旧 JSON headers 解析失败: %v", err)
	}
	legacyHeaders := legacyNode["headers"].(map[string]any)
	if legacyHeaders["Host"] != "m.baidu.com" || legacyHeaders["X-Alpha"] != "1" {
		t.Fatalf("旧 JSON headers 解析结果不对: %#v", legacyHeaders)
	}
}

// NekoBox 的 ?t=auto 必须走 base64 URI 列表，cns:// 与 tsubasa://import/v1/ 均按其解析器能识别的格式输出。
func TestNekoBoxAutoSubscriptionOutput(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/clash/subscribe?t=auto", nil)
	req.Header.Set("User-Agent", "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)")
	if got := resolveClientType(req); got != "v2ray" {
		t.Fatalf("NekoBox UA 应识别为 v2ray，got=%q", got)
	}

	proxies := []substore.Proxy{
		{"name": "cns", "type": "cns", "server": "203.0.113.10", "port": 23333, "password": "pw", "key": "Meng", "flag": "httpUDP", "udp": true, "headers": map[string]any{"Host": "m.baidu.com"}},
		{"name": "tsubasa", "type": "tsubasa", "server": "203.0.113.10", "port": 30000, "password": "pw2", "fec": true, "obfs": true, "paths": 4, "port-range": "30000-30063", "port-hop": 30},
	}
	out, handled, err := produceURISubscriptionWithCustomProtocols(proxies, "v2ray", &substore.ProduceOptions{})
	if err != nil || !handled {
		t.Fatalf("produce v2ray 失败: handled=%v err=%v", handled, err)
	}
	decoded, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		t.Fatalf("v2ray 输出不是有效 base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 2 {
		t.Fatalf("期望 2 行 URI，got=%d: %s", len(lines), decoded)
	}
	if !strings.HasPrefix(lines[0], "cns://") || !strings.Contains(lines[0], "host=m.baidu.com") {
		t.Fatalf("cns URI 不符合预期: %s", lines[0])
	}
	if !strings.HasPrefix(lines[1], "tsubasa://import/v1/") {
		t.Fatalf("tsubasa URI 必须是 NekoBox 支持的 import/v1: %s", lines[1])
	}
	raw, err := decodeBase64Flexible(strings.TrimPrefix(lines[1], "tsubasa://import/v1/"))
	if err != nil {
		t.Fatalf("解码 tsubasa import/v1 失败: %v", err)
	}
	var payload tsubasaImportV1Payload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("解析 tsubasa import/v1 JSON 失败: %v (%s)", err, raw)
	}
	if payload.PortRange != "30000-30063" || payload.PortHopSeconds != 30 || payload.Paths != 4 {
		t.Fatalf("tsubasa import/v1 缺少跳跃参数: %s", raw)
	}
}

func TestParseTsubasaInvalidURI(t *testing.T) {
	cases := []string{
		"tsubasa://p@h:443?transport=quic#bad",
		"tsubasa://p@h:443?look=quic#missing-sni",
		"tsubasa://p@h:443?look=quic&sni=a.example&obfs=tls#conflict",
		"tsubasa://p@h:443?transport=tcp&via=relay#tcp-via",
	}
	for _, c := range cases {
		if _, err := ParseProxyURL(c); err == nil {
			t.Errorf("非法 tsubasa URI 应报错: %s", c)
		}
	}
}

func TestMixedSubscriptionWithCNSAndTsubasa(t *testing.T) {
	plain := strings.Join([]string{
		"cns://pw@10.0.0.1:23333?udp=1&host=cdn.example#CNS1",
		"tsubasa://tpass@10.0.0.2:15300?look=quic&sni=www.example.org#TS1",
		"ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388#SS1",
	}, "\n")

	for _, tc := range []struct {
		name string
		body string
	}{
		{"plain", plain},
		{"base64", base64.StdEncoding.EncodeToString([]byte(plain))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes, kind, _, err := preprocessSubscription([]byte(tc.body))
			if err != nil {
				t.Fatalf("preprocessSubscription 失败: %v", err)
			}
			if kind != proxyparser.ContentURIList {
				t.Fatalf("期望 ContentURIList，got=%v", kind)
			}
			if len(nodes) != 3 {
				t.Fatalf("期望 3 个节点，got=%d (%#v)", len(nodes), nodes)
			}
			if nodes[0]["type"] != "cns" || nodes[1]["type"] != "tsubasa" || nodes[2]["type"] != "ss" {
				t.Fatalf("节点类型顺序不对: %v, %v, %v", nodes[0]["type"], nodes[1]["type"], nodes[2]["type"])
			}

			subProxies := make([]substore.Proxy, 0, len(nodes))
			for _, n := range nodes {
				subProxies = append(subProxies, substore.Proxy(n))
			}

			uriOut, handled, err := produceURISubscriptionWithCustomProtocols(subProxies, "uri", &substore.ProduceOptions{})
			if err != nil || !handled {
				t.Fatalf("produce uri 失败: handled=%v err=%v", handled, err)
			}
			if !strings.Contains(uriOut, "cns://") || !strings.Contains(uriOut, "tsubasa://") || !strings.Contains(uriOut, "ss://") {
				t.Fatalf("uri 输出缺少协议: %s", uriOut)
			}

			v2Out, handled, err := produceURISubscriptionWithCustomProtocols(subProxies, "v2ray", &substore.ProduceOptions{})
			if err != nil || !handled {
				t.Fatalf("produce v2ray 失败: handled=%v err=%v", handled, err)
			}
			decoded, err := base64.StdEncoding.DecodeString(v2Out)
			if err != nil {
				t.Fatalf("v2ray 输出不是有效 base64: %v", err)
			}
			if string(decoded) != uriOut {
				t.Fatalf("v2ray 解码后与 uri 不一致:\ngot:  %s\nwant: %s", string(decoded), uriOut)
			}
		})
	}
}
