package runner

import (
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/match"
	"github.com/patchseer/patchseer/internal/osv"
	"github.com/patchseer/patchseer/internal/sources"
	"github.com/patchseer/patchseer/internal/translate"
	"slices"
)

// StatusSchema is what a health checker reading status.json checks before anything else (spec §7.3).
const StatusSchema = "patchseer-status@1"

// Status is state\status.json. It carries COUNTS and fixed reader names only, never product
// names, CVE IDs or paths, because a health checker reading status.json may send what it shows
// elsewhere (spec §7.3).
type Status struct {
	Schema         string              `json:"schema"`
	Version        string              `json:"version"`
	LaunchedBy     string              `json:"launched_by"`             // schedule | hand (milestone 5)
	Window         string              `json:"window,omitempty"`        // a scheduled run's console window: visible | none | unknown (installer milestone)
	WindowWanted   string              `json:"window_wanted,omitempty"` // settings.json's scheduled_window for that run: hidden | visible
	StartedAt      string              `json:"started_at"`
	FinishedAt     string              `json:"finished_at"`
	Outcome        string              `json:"outcome"`                  // ok | failed | interrupted_by_sleep (offline from milestone 2)
	FailedBecause  []string            `json:"failed_because,omitempty"` // fixed snake_case cause codes, each once; only when outcome is failed
	Practice       bool                `json:"practice"`
	Readers        []inventory.Verdict `json:"readers"`
	InventoryItems int                 `json:"inventory_items"`
	Translations   translate.Coverage  `json:"translations"`
	WatchAreas     map[string]string   `json:"watch_areas"` // milestone 1: "inventory_only"; code_dependencies may be "not_configured"
	// UnfinishedAreas are the areas a check of which did not work this run; NotCheckedHere are the cause
	// codes that last on this PC (match.CauseKind).
	UnfinishedAreas []string            `json:"unfinished_areas,omitempty"`
	NotCheckedHere  []string            `json:"not_checked_here,omitempty"`
	ProjectRoots    int                 `json:"project_roots"` // existing project folders read (a count, never the paths)
	OpenUrgent      int                 `json:"open_urgent"`
	PendingPush     bool                `json:"pending_push"`
	Push            string              `json:"push,omitempty"` // off | invalid | practice | sent | pending | idle (milestone 3b)
	PeakMemoryMB    float64             `json:"peak_memory_mb"`
	GoPeakMB        float64             `json:"go_peak_mb"` // Go's own memory at its sampled highest (2026-11-08)
	SleptSeconds    float64             `json:"slept_seconds"`
	Network         string              `json:"network,omitempty"`        // up | offline (milestone 2)
	OfflineStreak   int                 `json:"offline_streak,omitempty"` // offline runs in a row, interrupted runs not counted
	Sources         *sources.Summary    `json:"sources,omitempty"`        // counts and source IDs only
	Findings        *FindingsSummary    `json:"findings,omitempty"`       // milestone 3b: counts by tier
	OSV             *osv.Summary        `json:"osv,omitempty"`            // queries sent, answered, NOT CHECKED
	Records         *RecordsSummary     `json:"records,omitempty"`        // CVE records and MSRC documents
	UpdateCheck     *UpdateCheckSummary `json:"update_check,omitempty"`   // the Chrome update-check
	EPSS            *EPSSSummary        `json:"epss,omitempty"`           // milestone 3c: the EPSS file
	Digest          *DigestSummary      `json:"digest,omitempty"`         // milestone 4: counts and dates only
	Popups          *PopupStatus        `json:"popups,omitempty"`         // the Windows pop-ups: fixed codes and a count
	Release         *ReleaseStatus      `json:"release,omitempty"`        // is a newer PatchSeer out
	Notes           []string            `json:"notes,omitempty"`
}

// addCauses sorts one area's causes by what they mean for the page.
func (st *Status) addCauses(c match.Coverage) {
	for _, cause := range c.Causes {
		switch match.KindOf(cause) {
		case match.Unfinished:
			if !slices.Contains(st.UnfinishedAreas, c.Area) {
				st.UnfinishedAreas = append(st.UnfinishedAreas, c.Area)
			}
		case match.Lasting:
			if !slices.Contains(st.NotCheckedHere, cause) {
				st.NotCheckedHere = append(st.NotCheckedHere, cause)
			}
		}
	}
}
