package caido

import (
	"context"
	"fmt"
	"strings"
)

// SitemapPage is one page of Caido's hierarchical sitemap. Caido's sitemap
// queries have no native pagination, so pages are sliced client-side.
type SitemapPage struct {
	Entries    []SitemapEntry `json:"entries"`
	Page       int            `json:"page"`
	PageSize   int            `json:"page_size"`
	TotalPages int            `json:"total_pages"`
	TotalCount int            `json:"total_count"`
	HasMore    bool           `json:"has_more"`
}

// SitemapEntry is one node of the sitemap tree.
type SitemapEntry struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Label          string          `json:"label"`
	HasDescendants bool            `json:"has_descendants"`
	Metadata       map[string]any  `json:"metadata,omitempty"`
	Request        *SitemapSummary `json:"request,omitempty"`
	Related        *SitemapRelated `json:"related_requests,omitempty"`
}

// SitemapSummary is a compact request shape (same field names as list_requests).
type SitemapSummary struct {
	Method     string  `json:"method,omitempty"`
	Path       string  `json:"path,omitempty"`
	StatusCode int     `json:"status_code,omitempty"`
	Length     int     `json:"length,omitempty"`
	Roundtrip  float64 `json:"roundtrip_ms,omitempty"`
}

// SitemapRelated groups the most recent requests under one sitemap entry.
type SitemapRelated struct {
	Requests   []SitemapSummary `json:"requests"`
	TotalCount int              `json:"total_count"`
}

const (
	sitemapPageSize = 30
	maxSitemapPage  = 200
)

type sitemapResponse struct {
	StatusCode int     `json:"statusCode"`
	Length     int     `json:"length"`
	Roundtrip  float64 `json:"roundtripTime"`
}

type sitemapRequest struct {
	Method   string           `json:"method"`
	Path     string           `json:"path"`
	Response *sitemapResponse `json:"response"`
}

type sitemapMetadata struct {
	IsTLS *bool `json:"isTls"`
	Port  int   `json:"port"`
}

type sitemapNode struct {
	ID             string           `json:"id"`
	Kind           string           `json:"kind"`
	Label          string           `json:"label"`
	HasDescendants bool             `json:"hasDescendants"`
	Metadata       *sitemapMetadata `json:"metadata"`
	Request        *sitemapRequest  `json:"request"`
}

func summaryOf(req *sitemapRequest) *SitemapSummary {
	if req == nil || (req.Method == "" && req.Path == "") {
		return nil
	}
	out := &SitemapSummary{Method: req.Method, Path: req.Path}
	if req.Response != nil {
		out.StatusCode = req.Response.StatusCode
		out.Length = req.Response.Length
		out.Roundtrip = req.Response.Roundtrip
	}
	return out
}

func (n sitemapNode) toEntry() SitemapEntry {
	entry := SitemapEntry{ID: n.ID, Kind: n.Kind, Label: n.Label, HasDescendants: n.HasDescendants}
	if n.Metadata != nil {
		meta := map[string]any{}
		if n.Metadata.IsTLS != nil {
			meta["is_tls"] = *n.Metadata.IsTLS
		}
		if n.Metadata.Port > 0 {
			meta["port"] = n.Metadata.Port
		}
		if len(meta) > 0 {
			entry.Metadata = meta
		}
	}
	entry.Request = summaryOf(n.Request)
	return entry
}

const sitemapRootsQuery = `query GetSitemapRoots($scopeId:ID){
  sitemapRootEntries(scopeId:$scopeId){
    edges { node { id kind label hasDescendants metadata { ... on SitemapEntryMetadataDomain { isTls port } } request { method path response { statusCode } } } }
    count { value }
  }
}`

const sitemapDescendantsQuery = `query GetSitemapDescendants($parentId:ID!,$depth:SitemapDescendantsDepth!){
  sitemapDescendantEntries(parentId:$parentId,depth:$depth){
    edges { node { id kind label hasDescendants request { method path response { statusCode } } } }
    count { value }
  }
}`

const sitemapEntryQuery = `query GetSitemapEntry($id:ID!){
  sitemapEntry(id:$id){
    id kind label hasDescendants
    metadata { ... on SitemapEntryMetadataDomain { isTls port } }
    request { method path response { statusCode length roundtripTime } }
    requests(first:30,order:{by:CREATED_AT,ordering:DESC}){
      edges { node { method path response { statusCode length } } }
      count { value }
    }
  }
}`

// ListSitemap browses sitemap roots (no parent) or a subtree. depth is DIRECT
// or ALL; page_size is capped at Caido's documented 30 per page.
func (c *Client) ListSitemap(ctx context.Context, scopeID, parentID, depth string, page, pageSize int) (*SitemapPage, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = sitemapPageSize
	}
	if pageSize > maxSitemapPage {
		pageSize = maxSitemapPage
	}
	depth = strings.ToUpper(strings.TrimSpace(depth))
	if depth != "ALL" {
		depth = "DIRECT"
	}
	var nodes []sitemapNode
	var total int
	if strings.TrimSpace(parentID) != "" {
		var data struct {
			Edges []struct {
				Node sitemapNode `json:"node"`
			} `json:"edges"`
			Count struct {
				Value int `json:"value"`
			} `json:"count"`
		}
		var envelope struct {
			SitemapDescendantEntries *struct {
				Edges []struct {
					Node sitemapNode `json:"node"`
				} `json:"edges"`
				Count struct {
					Value int `json:"value"`
				} `json:"count"`
			} `json:"sitemapDescendantEntries"`
		}
		if err := c.query(ctx, sitemapDescendantsQuery, map[string]any{"parentId": strings.TrimSpace(parentID), "depth": depth}, &envelope); err != nil {
			return nil, err
		}
		if envelope.SitemapDescendantEntries != nil {
			data.Edges = envelope.SitemapDescendantEntries.Edges
			data.Count = envelope.SitemapDescendantEntries.Count
		}
		for _, edge := range data.Edges {
			nodes = append(nodes, edge.Node)
		}
		total = data.Count.Value
	} else {
		var scope any
		if strings.TrimSpace(scopeID) != "" {
			scope = strings.TrimSpace(scopeID)
		}
		var data struct {
			SitemapRootEntries *struct {
				Edges []struct {
					Node sitemapNode `json:"node"`
				} `json:"edges"`
				Count struct {
					Value int `json:"value"`
				} `json:"count"`
			} `json:"sitemapRootEntries"`
		}
		if err := c.query(ctx, sitemapRootsQuery, map[string]any{"scopeId": scope}, &data); err != nil {
			return nil, err
		}
		if data.SitemapRootEntries != nil {
			for _, edge := range data.SitemapRootEntries.Edges {
				nodes = append(nodes, edge.Node)
			}
			total = data.SitemapRootEntries.Count.Value
		}
	}
	if total == 0 {
		total = len(nodes)
	}
	skip := (page - 1) * pageSize
	if skip > len(nodes) {
		skip = len(nodes)
	}
	end := skip + pageSize
	if end > len(nodes) {
		end = len(nodes)
	}
	entries := make([]SitemapEntry, 0, end-skip)
	for _, node := range nodes[skip:end] {
		entries = append(entries, node.toEntry())
	}
	pages := 0
	if total > 0 {
		pages = (total + pageSize - 1) / pageSize
	}
	return &SitemapPage{
		Entries: entries, Page: page, PageSize: pageSize,
		TotalPages: pages, TotalCount: total, HasMore: page < pages,
	}, nil
}

// ViewSitemapEntry returns one sitemap entry plus its recent requests.
func (c *Client) ViewSitemapEntry(ctx context.Context, entryID string) (*SitemapEntry, error) {
	if err := c.EnsureToken(ctx); err != nil {
		return nil, err
	}
	if strings.TrimSpace(entryID) == "" {
		return nil, fmt.Errorf("entry_id is required")
	}
	type relatedRequest struct {
		Method   string `json:"method"`
		Path     string `json:"path"`
		Response *struct {
			StatusCode int `json:"statusCode"`
			Length     int `json:"length"`
		} `json:"response"`
	}
	var data struct {
		SitemapEntry *struct {
			ID             string           `json:"id"`
			Kind           string           `json:"kind"`
			Label          string           `json:"label"`
			HasDescendants bool             `json:"hasDescendants"`
			Metadata       *sitemapMetadata `json:"metadata"`
			Request        *sitemapRequest  `json:"request"`
			Requests       *struct {
				Edges []struct {
					Node relatedRequest `json:"node"`
				} `json:"edges"`
				Count struct {
					Value int `json:"value"`
				} `json:"count"`
			} `json:"requests"`
		} `json:"sitemapEntry"`
	}
	if err := c.query(ctx, sitemapEntryQuery, map[string]any{"id": strings.TrimSpace(entryID)}, &data); err != nil {
		return nil, err
	}
	wire := data.SitemapEntry
	if wire == nil {
		return nil, fmt.Errorf("Caido sitemap entry %s not found", entryID)
	}
	node := sitemapNode{ID: wire.ID, Kind: wire.Kind, Label: wire.Label, HasDescendants: wire.HasDescendants, Metadata: wire.Metadata, Request: wire.Request}
	entry := node.toEntry()
	related := &SitemapRelated{Requests: []SitemapSummary{}}
	if wire.Requests != nil {
		related.TotalCount = wire.Requests.Count.Value
		for _, edge := range wire.Requests.Edges {
			summary := SitemapSummary{Method: edge.Node.Method, Path: edge.Node.Path}
			if edge.Node.Response != nil {
				summary.StatusCode = edge.Node.Response.StatusCode
				summary.Length = edge.Node.Response.Length
			}
			if summary.Method != "" || summary.Path != "" {
				related.Requests = append(related.Requests, summary)
			}
		}
	}
	entry.Related = related
	return &entry, nil
}
