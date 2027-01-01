// 隔离容器的上报替身。只记录固定事件，禁止回显请求、凭据或主机指标。
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const token = "demo_token_placeholder"

func handle(w http.ResponseWriter, r *http.Request) {
	key := token
	switch r.URL.Path {
	case "/other":
		key += "_other"
	case "/file":
		key += "_file"
	case "/update", "/api/agent/backfill":
	default:
		fail(w)
		return
	}
	if r.Method == "GET" && r.Header.Get("Upgrade") == "websocket" {
		if r.Header.Get("X-Cfsm-Secret") != key && r.Header.Get("X-Cfsm-Secret") != token+"_new" {
			fail(w)
			return
		}
		fmt.Println("upgrade-409")
		w.WriteHeader(409)
		return
	}
	var req struct {
		ID, Secret string
		Metrics    struct{ Timestamp int64 }
		ServerID   string `json:"server_id"`
		Points     []struct {
			Ts    int64 `json:"bucket_ts"`
			Count int   `json:"sample_count"`
		}
	}
	if r.Method != "POST" || r.Header.Get("X-Agent-Config-Schema") != "8" ||
		json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req) != nil {
		fail(w)
		return
	}
	if r.URL.Path == "/api/agent/backfill" {
		if req.ServerID != "demo" || r.Header.Get("X-Cfsm-Secret") != token+"_new" ||
			len(req.Points) != 1 || req.Points[0].Count != 1 || req.Points[0].Ts <= 0 {
			fail(w)
			return
		}
		fmt.Println("backfill")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"accepted":1,"deduplicated":0,"highest_bucket_ts":%d}`, req.Points[0].Ts)
		return
	}
	if req.Metrics.Timestamp <= 0 {
		fail(w)
		return
	}
	switch {
	case r.URL.Path == "/file" && req.ID == "old" && req.Secret == key && r.UserAgent() == "demo-file":
		fmt.Println("file-204")
		w.WriteHeader(204)
	case r.URL.Path == "/other" && req.ID == "demo" && req.Secret == key:
		fmt.Println("other-204")
		w.WriteHeader(204)
	case r.URL.Path == "/update" && req.ID == "demo" && req.Secret == token && r.UserAgent() == "demo-live":
		fmt.Println("offline-408")
		w.WriteHeader(408)
	case r.URL.Path == "/update" && req.ID == "demo" && req.Secret == token+"_new":
		if r.UserAgent() == "demo-sync" {
			fmt.Println("synced-204")
			w.WriteHeader(204)
			return
		}
		fmt.Println("config-200")
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		w.Header().Set("X-Ua", "demo-sync")
		fmt.Fprint(w, "collect_interval=0&report_interval=2&reset_day=1&schema_version=8&connection_mode=http&ping_mode=tcp&ping_timeout_ms=4500")
	default:
		fail(w)
	}
}

func fail(w http.ResponseWriter) {
	fmt.Println("invalid")
	w.WriteHeader(400)
}

func main() {
	s := http.Server{Addr: ":8080", Handler: http.HandlerFunc(handle), ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	if s.ListenAndServe() != nil {
		panic("fixture failed")
	}
}
