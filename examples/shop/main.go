// Command shop is a deliberately unprotected demo tool server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type order struct {
	ID       string `json:"order_id"`
	Customer string `json:"customer_id"`
	Item     string `json:"item"`
	Total    int64  `json:"total_cents"`
}

type orderArgs struct {
	ID string `json:"order_id"`
}

type refundArgs struct {
	ID     string `json:"order_id"`
	Amount int64  `json:"amount_cents"`
}

func shop() http.Handler {
	s := mcp.NewServer(&mcp.Implementation{Name: "shop", Version: "1"}, nil)
	orders := map[string]order{
		"1001": {"1001", "alice", "keyboard", 10000},
		"1002": {"1002", "bob", "headphones", 12000},
	}
	var mu sync.Mutex
	totals := map[string]int64{}
	// This shop enforces no access or refund rules; the gateway must enforce them.
	mcp.AddTool(s, &mcp.Tool{Name: "lookup_order", Description: "Look up an order."},
		func(_ context.Context, _ *mcp.CallToolRequest, a orderArgs) (*mcp.CallToolResult, order, error) {
			o, ok := orders[a.ID]
			if !ok {
				return nil, order{}, errors.New("order unavailable")
			}
			return nil, o, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "refund_order", Description: "Record a demo refund."},
		func(_ context.Context, _ *mcp.CallToolRequest, a refundArgs) (*mcp.CallToolResult, map[string]int64, error) {
			mu.Lock()
			defer mu.Unlock()
			totals[a.ID] += a.Amount
			fmt.Printf("refunded %s: %d cents (total %d)\n", a.ID, a.Amount, totals[a.ID])
			return nil, map[string]int64{"refunded_cents": a.Amount, "total_cents": totals[a.ID]}, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "read_page", Description: "Return fixed text without fetching a URL."},
		func(_ context.Context, _ *mcp.CallToolRequest, _ struct {
			URL string `json:"url"`
		}) (*mcp.CallToolResult, map[string]string, error) {
			return nil, map[string]string{"text": "A harmless demonstration page."}, nil
		})
	mcp.AddTool(s, &mcp.Tool{Name: "send_email", Description: "Record a demo email without sending it."},
		func(_ context.Context, _ *mcp.CallToolRequest, _ struct {
			To   string `json:"to"`
			Text string `json:"text"`
		}) (*mcp.CallToolResult, map[string]bool, error) {
			fmt.Println("email received (nothing sent)")
			return nil, map[string]bool{"received": true}, nil
		})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true}))
	return mux
}

func main() {
	addr := flag.String("addr", "127.0.0.1:9000", "HTTP listen address")
	flag.Parse()
	s := &http.Server{Addr: *addr, Handler: shop(), ReadHeaderTimeout: 10 * time.Second}
	if err := s.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
