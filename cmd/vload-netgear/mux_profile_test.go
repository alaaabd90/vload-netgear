package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestYamuxProfileBudgets(t *testing.T) {
	a := &app{dir: t.TempDir(), identity: testIdentity(t)}
	for _, limit := range []int{1, 2, 4, 8, 12, 16, 24, 32, 64} {
		for _, pad := range []bool{false, true} {
			t.Run(fmt.Sprintf("max%d/padding%t", limit, pad), func(t *testing.T) {
				link := strings.Replace(androidExportLinks()["vless-reality"], "muxConcurrency=2#", fmt.Sprintf("muxConcurrency=%d&muxPadding=%t#", limit, pad), 1)
				p, err := parseLockedNative([]byte(link))
				if err != nil {
					t.Fatal(err)
				}
				out, err := a.effectiveConfig(p.Config)
				if err != nil {
					t.Fatal(err)
				}
				var doc struct {
					Outbounds []struct {
						Mux struct {
							Enabled  bool
							Padding  bool
							Protocol string
							Max      int `json:"max_connections"`
							Min      int `json:"min_streams"`
						} `json:"multiplex"`
					}
				}
				if err = json.Unmarshal(out, &doc); err != nil {
					t.Fatal(err)
				}
				for _, o := range doc.Outbounds {
					m := o.Mux
					if m.Enabled && m.Protocol == "yamux" && m.Max == limit && m.Min == 4 && m.Padding == pad {
						return
					}
				}
				t.Fatal("effective mux configuration changed")
			})
		}
	}
}
