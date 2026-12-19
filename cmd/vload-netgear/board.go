package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
)

func readBoard(read func(string) ([]byte, error)) string {
	result := "Device tree unavailable"
	for _, root := range []string{"/sys/firmware/devicetree/base/", "/proc/device-tree/"} {
		b, e := read(root + "qcom,board-id")
		m, f := read(root + "qcom,msm-id")
		if e != nil || f != nil {
			if errors.Is(e, os.ErrPermission) || errors.Is(f, os.ErrPermission) {
				result = "Device tree access denied"
			}
			continue
		}
		i, ok := boardCatalog[hex.EncodeToString(b)+":"+hex.EncodeToString(m)]
		if !ok {
			return "No exact stock board and SoC match"
		}
		return fmt.Sprintf("Stock device tree #%d (board and SoC match only)", i)
	}
	return result
}
func (a *app) boardAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "GET only", 405)
		return
	}
	if a.runtime == nil || a.runtime.helper == "" {
		http.Error(w, "Router only", 409)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, map[string]string{"result": readBoard(os.ReadFile), "geometry": geometry(os.DirFS("/"))})
}
