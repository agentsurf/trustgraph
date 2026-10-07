// A small order service that audits what it does.
//
//	go run ./examples/orders-go
//
// It listens on 127.0.0.1:18083 (ORDERS_PORT changes it) and reads
// TRUSTGRAPH_TENANT and TRUSTGRAPH_COLLECTOR from the environment.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/agentsurf/trustgraph/sdk/go/audit"
)

const source = "orders-go"

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func main() {
	em, err := audit.NewEmitter(audit.Config{
		Tenant: os.Getenv("TRUSTGRAPH_TENANT"), SourceID: source,
		Endpoint: env("TRUSTGRAPH_COLLECTOR", "http://127.0.0.1:4318"),
	})
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	orders := map[string]any{}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /orders", func(w http.ResponseWriter, r *http.Request) {
		reply := func(status int, body any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
		}
		user := r.Header.Get("X-User")
		if user == "" {
			reply(http.StatusUnauthorized, map[string]any{"error": "send X-User: who is placing the order"})
			return
		}
		var order struct {
			Amount        float64 `json:"amount"`
			Currency      string  `json:"currency"`
			CustomerEmail string  `json:"customer_email"`
		}
		json.NewDecoder(r.Body).Decode(&order)
		if order.Currency == "" {
			order.Currency = "EUR"
		}
		id := make([]byte, 4)
		rand.Read(id)
		orderID := "ord-" + hex.EncodeToString(id)
		// Carry the caller's chain id if it sent one; start a chain if not.
		ctx := audit.WithCorrelation(r.Context(), audit.CorrelationFromHeaders(r.Header))
		p := audit.OrderPlacedParams{
			Core: audit.Core{
				Principal: []audit.Principal{{Kind: "human", ID: user}, {Kind: "service", ID: source}},
				Outcome:   "succeeded", Resource: "order/" + orderID,
			},
			OrderID: orderID, Amount: order.Amount, Currency: order.Currency,
		}
		if order.CustomerEmail != "" {
			p.CustomerEmail = &order.CustomerEmail
		}
		// Fail-closed: this returns only once the collector has the event
		// on disk. Record first, then act.
		if err := em.OrderPlaced(ctx, p); err != nil {
			// Not recorded means not done.
			reply(http.StatusServiceUnavailable, map[string]any{"error": "the order was not placed: it could not be recorded", "why": err.Error()})
			return
		}
		mu.Lock()
		orders[orderID] = order // the business action
		n := len(orders)
		mu.Unlock()
		reply(http.StatusCreated, map[string]any{"order_id": orderID, "orders_placed": n})
	})

	addr := "127.0.0.1:" + env("ORDERS_PORT", "18083")
	srv := &http.Server{Addr: addr, Handler: mux}
	go func() {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		<-stop
		srv.Close()
	}()
	fmt.Println("orders service (go) listening on", addr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
	em.Close(context.Background()) // sends what is outstanding and a final heartbeat
}
