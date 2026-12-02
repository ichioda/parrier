package agent

import (
	"math"
	"sync"
	"time"
)

// Role is one bounded worker role.
type Role string

const (
	RoleRecon    Role = "recon"
	RoleExploit  Role = "exploit"
	RoleValidate Role = "validate"
	RoleReport   Role = "report"
	RoleCleanup  Role = "cleanup"
)

var validRoles = map[Role]bool{
	RoleRecon: true, RoleExploit: true, RoleValidate: true, RoleReport: true, RoleCleanup: true,
}

// AgentSpec is one spawn request.
type AgentSpec struct {
	Role Role   `json:"role" jsonschema:"description=recon | exploit | validate | report | cleanup"`
	Task string `json:"task" jsonschema:"description=What this worker must accomplish"`
	// TodoID is the lead todo this worker covers. It is marked in_progress when
	// the worker starts and done, or blocked if it fails, when the worker ends.
	TodoID string `json:"todo_id,omitempty" jsonschema:"description=Optional id of the lead todo this worker covers (e.g. todo-3). It is marked in_progress when the worker starts and done, or blocked if it fails, when the worker ends."`
}

// TechnologyObservation mirrors the completion technology shape.
type TechnologyObservation struct {
	Product  string `json:"product"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence"`
	Source   string `json:"source,omitempty"`
}

// WorkerCompletion is agent_finish's structured payload plus terminal status.
type WorkerCompletion struct {
	Name            string                  `json:"name"`
	Role            string                  `json:"role"`
	Status          string                  `json:"status"`
	Success         bool                    `json:"success"`
	Summary         string                  `json:"summary,omitempty"`
	Findings        string                  `json:"findings,omitempty"`
	OpenItems       []string                `json:"open_items,omitempty"`
	Recommendations []string                `json:"recommendations,omitempty"`
	Technologies    []TechnologyObservation `json:"technologies,omitempty"`
	FindingIDs      []string                `json:"finding_ids,omitempty"`
	Error           string                  `json:"error,omitempty"`
}

type workerState struct {
	mu         sync.Mutex
	finished   bool
	completion WorkerCompletion
}

func (w *workerState) Finished() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.finished
}

func (w *workerState) Complete(c WorkerCompletion) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.completion = c
	w.finished = true
}

func (w *workerState) Completion() WorkerCompletion {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.completion
}

// workerIterations translates the config value to the Eino ceiling. Eino's
// ADK clamps MaxIterations 0 to a 20-iteration default — 0 can NOT mean
// unlimited there — so unbounded (0) is expressed as a number no run can
// reach, and an explicit PARRIER_MAX_CHILD_TURNS keeps its exact ceiling.
func workerIterations(maxChildTurns int) int {
	if maxChildTurns > 0 {
		return maxChildTurns
	}
	return math.MaxInt32
}

// maxInt of two ints.
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func nowMS() int64 { return time.Now().UnixMilli() }
