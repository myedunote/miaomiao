package handler

import (
	"encoding/base64"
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
	if node["password"] != "my-secret" || node["fec"] != true || node["obfs"] != true || node["paths"] != 4 || node["port-range"] != "30000-50000" || node["port-hop-seconds"] != 30 {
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
	if back["port-range"] != "30000-50000" || back["port-hop-seconds"] != 30 || back["paths"] != 4 || back["fec"] != true {
		t.Fatalf("import/v1 往返不一致: %#v", back)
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
