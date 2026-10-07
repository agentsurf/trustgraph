package api

import (
	"net/http"
	"strings"

	"github.com/agentsurf/trustgraph/internal/access"
)

type (
	accessQuery = access.Query
	grant       = access.Grant
	narrowed    = access.Narrowed
)

// peekGrant reads the grant behind a request without deciding anything, so
// that a record can name who is asking. authorize makes every decision.
func peekGrant(s *Server, r *http.Request) (access.Grant, error) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return access.Lookup(r.Context(), s.DB, token)
}
