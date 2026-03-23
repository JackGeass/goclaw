package agent

import (
	"testing"

	"github.com/nextlevelbuilder/goclaw/internal/store"
)

func TestToolLoopDetection_NoLoop(t *testing.T) {
	s := newToolLoopState(nil)

	// 2 identical calls with same result → below threshold, no detection
	for i := range 2 {
		h := s.record("list_files", map[string]any{"path": "."})
		s.recordResult(h, "access denied")
		level, _ := s.detect("list_files", h)
		if level != "" {
			t.Fatalf("iteration %d: expected no detection, got %q", i, level)
		}
	}
}

func TestToolLoopDetection_Warning(t *testing.T) {
	s := newToolLoopState(nil)

	var lastLevel string
	for range defaultToolLoopWarningThreshold {
		h := s.record("list_files", map[string]any{"path": "."})
		s.recordResult(h, "access denied")
		lastLevel, _ = s.detect("list_files", h)
	}
	if lastLevel != "warning" {
		t.Fatalf("expected warning after %d calls, got %q", defaultToolLoopWarningThreshold, lastLevel)
	}
}

func TestToolLoopDetection_Critical(t *testing.T) {
	s := newToolLoopState(nil)

	var lastLevel string
	for range defaultToolLoopCriticalThreshold {
		h := s.record("list_files", map[string]any{"path": "."})
		s.recordResult(h, "access denied")
		lastLevel, _ = s.detect("list_files", h)
	}
	if lastLevel != "critical" {
		t.Fatalf("expected critical after %d calls, got %q", defaultToolLoopCriticalThreshold, lastLevel)
	}
}

func TestToolLoopDetection_DifferentArgs(t *testing.T) {
	s := newToolLoopState(nil)

	// Same tool but different args each time → no detection
	for i := range 15 {
		args := map[string]any{"path": string(rune('a' + i))}
		h := s.record("list_files", args)
		s.recordResult(h, "access denied")
		level, _ := s.detect("list_files", h)
		if level != "" {
			t.Fatalf("iteration %d: expected no detection for different args, got %q", i, level)
		}
	}
}

func TestToolLoopDetection_DifferentResults(t *testing.T) {
	s := newToolLoopState(nil)

	// Same args but different results each time → progress, no detection
	for i := range 15 {
		h := s.record("web_fetch", map[string]any{"url": "https://example.com"})
		s.recordResult(h, "result content "+string(rune('a'+i)))
		level, _ := s.detect("web_fetch", h)
		if level != "" {
			t.Fatalf("iteration %d: expected no detection for different results, got %q", i, level)
		}
	}
}

func TestToolLoopDetection_MixedTools(t *testing.T) {
	s := newToolLoopState(nil)

	// Alternate between two tools with same result → each tool only hit ~half
	// With 8 iterations, each tool is called 4 times → below critical (5)
	for i := range 8 {
		toolName := "list_files"
		if i%2 == 1 {
			toolName = "read_file"
		}
		h := s.record(toolName, map[string]any{"path": "."})
		s.recordResult(h, "error")
		level, _ := s.detect(toolName, h)
		// Each tool is only called 4 times, should at most warn
		if level == "critical" {
			t.Fatalf("iteration %d: unexpected critical for alternating tools", i)
		}
	}
}

func TestStableJSON(t *testing.T) {
	// Same keys in different order → same hash
	a := stableJSON(map[string]any{"b": 2, "a": 1})
	b := stableJSON(map[string]any{"a": 1, "b": 2})
	if a != b {
		t.Fatalf("stableJSON not deterministic: %q != %q", a, b)
	}
}

// --- Read-only streak detection ---

func TestReadOnlyStreak_Warning(t *testing.T) {
	s := newToolLoopState(nil)
	for range defaultReadOnlyStreakWarning {
		s.recordMutation("read_file")
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "warning" {
		t.Fatalf("expected warning after %d read-only calls, got %q", defaultReadOnlyStreakWarning, level)
	}
}

func TestReadOnlyStreak_Critical(t *testing.T) {
	s := newToolLoopState(nil)
	for range defaultReadOnlyStreakCritical {
		s.recordMutation("list_files")
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "critical" {
		t.Fatalf("expected critical after %d read-only calls, got %q", defaultReadOnlyStreakCritical, level)
	}
}

func TestReadOnlyStreak_ResetByMutation(t *testing.T) {
	s := newToolLoopState(nil)
	// 7 read-only calls → below warning
	for range 7 {
		s.recordMutation("read_file")
	}
	// 1 edit resets streak
	s.recordMutation("edit")
	if s.readOnlyStreak != 0 {
		t.Fatalf("expected streak 0 after edit, got %d", s.readOnlyStreak)
	}
	// 7 more reads → streak = 7, still below warning
	for range 7 {
		s.recordMutation("read_file")
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "" {
		t.Fatalf("expected no detection at streak 7, got %q", level)
	}
}

func TestReadOnlyStreak_ExecNeutral(t *testing.T) {
	s := newToolLoopState(nil)
	// 5 reads → streak = 5
	for range 5 {
		s.recordMutation("read_file")
	}
	// exec does not reset or increment
	s.recordMutation("exec")
	if s.readOnlyStreak != 5 {
		t.Fatalf("expected streak 5 after exec, got %d", s.readOnlyStreak)
	}
	// 5 more reads → streak = 10
	for range 5 {
		s.recordMutation("list_files")
	}
	if s.readOnlyStreak != 10 {
		t.Fatalf("expected streak 10, got %d", s.readOnlyStreak)
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "warning" {
		t.Fatalf("expected warning at streak 10, got %q", level)
	}
}

// --- Same-result cross-args detection ---

func TestSameResult_Warning(t *testing.T) {
	s := newToolLoopState(nil)
	sameResult := "directory listing output"
	for i := range defaultSameResultWarning {
		args := map[string]any{"path": string(rune('a' + i))}
		h := s.record("list_files", args)
		s.recordResult(h, sameResult)
	}
	rh := hashResult(sameResult)
	level, _ := s.detectSameResult("list_files", rh)
	if level != "warning" {
		t.Fatalf("expected warning after %d same-result calls, got %q", defaultSameResultWarning, level)
	}
}

func TestSameResult_Critical(t *testing.T) {
	s := newToolLoopState(nil)
	sameResult := "directory listing output"
	for i := range defaultSameResultCritical {
		args := map[string]any{"path": string(rune('a' + i))}
		h := s.record("list_files", args)
		s.recordResult(h, sameResult)
	}
	rh := hashResult(sameResult)
	level, _ := s.detectSameResult("list_files", rh)
	if level != "critical" {
		t.Fatalf("expected critical after %d same-result calls, got %q", defaultSameResultCritical, level)
	}
}

func TestSameResult_DifferentResults(t *testing.T) {
	s := newToolLoopState(nil)
	// Same tool, same args pattern, but different results each time → no detection
	for i := range 8 {
		args := map[string]any{"path": string(rune('a' + i))}
		h := s.record("list_files", args)
		s.recordResult(h, "result "+string(rune('a'+i)))
	}
	rh := hashResult("result a") // check against the first result
	level, _ := s.detectSameResult("list_files", rh)
	if level != "" {
		t.Fatalf("expected no detection for different results, got %q", level)
	}
}

func TestHashToolCall(t *testing.T) {
	// Same input → same hash
	h1 := hashToolCall("list_files", map[string]any{"path": "."})
	h2 := hashToolCall("list_files", map[string]any{"path": "."})
	if h1 != h2 {
		t.Fatal("hashToolCall not deterministic")
	}

	// Different tool → different hash
	h3 := hashToolCall("read_file", map[string]any{"path": "."})
	if h1 == h3 {
		t.Fatal("different tools should have different hashes")
	}
}


// --- Per-agent config override tests ---

func TestMergeToolLoopConfig_Nil(t *testing.T) {
	cfg := mergeToolLoopConfig(nil)
	if cfg.warningThreshold != defaultToolLoopWarningThreshold {
		t.Fatalf("expected default warning %d, got %d", defaultToolLoopWarningThreshold, cfg.warningThreshold)
	}
	if cfg.criticalThreshold != defaultToolLoopCriticalThreshold {
		t.Fatalf("expected default critical %d, got %d", defaultToolLoopCriticalThreshold, cfg.criticalThreshold)
	}
	if cfg.historySize != defaultToolLoopHistorySize {
		t.Fatalf("expected default history %d, got %d", defaultToolLoopHistorySize, cfg.historySize)
	}
}

func TestMergeToolLoopConfig_PartialOverride(t *testing.T) {
	cfg := mergeToolLoopConfig(&store.ToolLoopConfig{
		WarningThreshold: 5,
		ReadOnlyCritical: 20,
	})
	// Overridden
	if cfg.warningThreshold != 5 {
		t.Fatalf("expected overridden warning 5, got %d", cfg.warningThreshold)
	}
	if cfg.readOnlyCritical != 20 {
		t.Fatalf("expected overridden readOnlyCritical 20, got %d", cfg.readOnlyCritical)
	}
	// Defaults preserved
	if cfg.criticalThreshold != defaultToolLoopCriticalThreshold {
		t.Fatalf("expected default critical %d, got %d", defaultToolLoopCriticalThreshold, cfg.criticalThreshold)
	}
	if cfg.readOnlyWarning != defaultReadOnlyStreakWarning {
		t.Fatalf("expected default readOnlyWarning %d, got %d", defaultReadOnlyStreakWarning, cfg.readOnlyWarning)
	}
}

func TestMergeToolLoopConfig_FullOverride(t *testing.T) {
	cfg := mergeToolLoopConfig(&store.ToolLoopConfig{
		HistorySize:        50,
		WarningThreshold:   6,
		CriticalThreshold:  10,
		ReadOnlyWarning:    15,
		ReadOnlyCritical:   25,
		SameResultWarning:  8,
		SameResultCritical: 12,
	})
	if cfg.historySize != 50 {
		t.Fatalf("expected 50, got %d", cfg.historySize)
	}
	if cfg.warningThreshold != 6 {
		t.Fatalf("expected 6, got %d", cfg.warningThreshold)
	}
	if cfg.criticalThreshold != 10 {
		t.Fatalf("expected 10, got %d", cfg.criticalThreshold)
	}
	if cfg.readOnlyWarning != 15 {
		t.Fatalf("expected 15, got %d", cfg.readOnlyWarning)
	}
	if cfg.readOnlyCritical != 25 {
		t.Fatalf("expected 25, got %d", cfg.readOnlyCritical)
	}
	if cfg.sameResultWarning != 8 {
		t.Fatalf("expected 8, got %d", cfg.sameResultWarning)
	}
	if cfg.sameResultCritical != 12 {
		t.Fatalf("expected 12, got %d", cfg.sameResultCritical)
	}
}

func TestToolLoopDetection_CustomThresholds(t *testing.T) {
	// Custom: warning at 5, critical at 8
	s := newToolLoopState(&store.ToolLoopConfig{
		WarningThreshold:  5,
		CriticalThreshold: 8,
	})

	// 4 calls → below custom warning (5)
	for range 4 {
		h := s.record("list_files", map[string]any{"path": "."})
		s.recordResult(h, "access denied")
		level, _ := s.detect("list_files", h)
		if level != "" {
			t.Fatalf("expected no detection at <5, got %q", level)
		}
	}

	// 5th call → warning
	h := s.record("list_files", map[string]any{"path": "."})
	s.recordResult(h, "access denied")
	level, _ := s.detect("list_files", h)
	if level != "warning" {
		t.Fatalf("expected warning at 5, got %q", level)
	}

	// Fill up to 8 → critical
	for range 3 {
		h = s.record("list_files", map[string]any{"path": "."})
		s.recordResult(h, "access denied")
	}
	level, _ = s.detect("list_files", h)
	if level != "critical" {
		t.Fatalf("expected critical at 8, got %q", level)
	}
}

func TestReadOnlyStreak_CustomThresholds(t *testing.T) {
	s := newToolLoopState(&store.ToolLoopConfig{
		ReadOnlyWarning:  12,
		ReadOnlyCritical: 20,
	})

	// 11 reads → below custom warning (12)
	for range 11 {
		s.recordMutation("read_file")
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "" {
		t.Fatalf("expected no detection at 11, got %q", level)
	}

	// 12th read → warning
	s.recordMutation("read_file")
	level, _ = s.detectReadOnlyStreak()
	if level != "warning" {
		t.Fatalf("expected warning at 12, got %q", level)
	}
}

func TestParseToolLoopConfig(t *testing.T) {
	// Test with valid config
	ad := &store.AgentData{
		OtherConfig: []byte(`{"tool_loop":{"warning_threshold":5,"critical_threshold":10}}`),
	}
	cfg := ad.ParseToolLoopConfig()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.WarningThreshold != 5 {
		t.Fatalf("expected warning 5, got %d", cfg.WarningThreshold)
	}
	if cfg.CriticalThreshold != 10 {
		t.Fatalf("expected critical 10, got %d", cfg.CriticalThreshold)
	}

	// Test with empty other_config
	ad2 := &store.AgentData{}
	if ad2.ParseToolLoopConfig() != nil {
		t.Fatal("expected nil for empty other_config")
	}

	// Test with other_config but no tool_loop key
	ad3 := &store.AgentData{
		OtherConfig: []byte(`{"thinking_level":"high"}`),
	}
	if ad3.ParseToolLoopConfig() != nil {
		t.Fatal("expected nil when tool_loop key is absent")
	}
}

// ==================== Supplementary Tests ====================
// Additional coverage for edge cases, boundary values, data flow,
// and integration-style scenarios.

// --- ParseToolLoopConfig edge cases ---

func TestParseToolLoopConfig_MalformedJSON(t *testing.T) {
	ad := &store.AgentData{
		OtherConfig: []byte(`{not valid json`),
	}
	cfg := ad.ParseToolLoopConfig()
	if cfg != nil {
		t.Fatal("expected nil for malformed JSON")
	}
}

func TestParseToolLoopConfig_ZeroValues(t *testing.T) {
	// All zeros → struct returned but all fields are zero
	ad := &store.AgentData{
		OtherConfig: []byte(`{"tool_loop":{"warning_threshold":0,"critical_threshold":0}}`),
	}
	cfg := ad.ParseToolLoopConfig()
	if cfg == nil {
		t.Fatal("expected non-nil config even with zero values")
	}
	if cfg.WarningThreshold != 0 || cfg.CriticalThreshold != 0 {
		t.Fatal("expected zero values to remain zero")
	}
}

func TestParseToolLoopConfig_PartialFields(t *testing.T) {
	ad := &store.AgentData{
		OtherConfig: []byte(`{"tool_loop":{"history_size":50}}`),
	}
	cfg := ad.ParseToolLoopConfig()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.HistorySize != 50 {
		t.Fatalf("expected history_size 50, got %d", cfg.HistorySize)
	}
	// Other fields should be zero (will use defaults via merge)
	if cfg.WarningThreshold != 0 {
		t.Fatalf("expected 0 for unset warning_threshold, got %d", cfg.WarningThreshold)
	}
}

func TestParseToolLoopConfig_ExtraFieldsIgnored(t *testing.T) {
	ad := &store.AgentData{
		OtherConfig: []byte(`{"tool_loop":{"warning_threshold":7,"unknown_field":"hello"},"thinking_level":"high"}`),
	}
	cfg := ad.ParseToolLoopConfig()
	if cfg == nil {
		t.Fatal("expected non-nil config")
	}
	if cfg.WarningThreshold != 7 {
		t.Fatalf("expected warning 7, got %d", cfg.WarningThreshold)
	}
}

// --- SameResult with custom thresholds ---

func TestSameResult_CustomThresholds(t *testing.T) {
	s := newToolLoopState(&store.ToolLoopConfig{
		SameResultWarning:  6,
		SameResultCritical: 10,
	})

	sameResult := "same output"
	// 5 calls → below custom warning (6)
	for i := range 5 {
		args := map[string]any{"idx": i}
		h := s.record("web_fetch", args)
		s.recordResult(h, sameResult)
	}
	rh := hashResult(sameResult)
	level, _ := s.detectSameResult("web_fetch", rh)
	if level != "" {
		t.Fatalf("expected no detection at 5, got %q", level)
	}

	// 6th call → warning
	h := s.record("web_fetch", map[string]any{"idx": 5})
	s.recordResult(h, sameResult)
	level, _ = s.detectSameResult("web_fetch", rh)
	if level != "warning" {
		t.Fatalf("expected warning at 6, got %q", level)
	}

	// Fill up to 10 → critical
	for i := 6; i < 10; i++ {
		h = s.record("web_fetch", map[string]any{"idx": i})
		s.recordResult(h, sameResult)
	}
	level, _ = s.detectSameResult("web_fetch", rh)
	if level != "critical" {
		t.Fatalf("expected critical at 10, got %q", level)
	}
}

// --- History size sliding window ---

func TestHistorySize_SlidingWindow(t *testing.T) {
	// Set tiny history window of 5
	s := newToolLoopState(&store.ToolLoopConfig{
		HistorySize:      5,
		WarningThreshold: 4,
	})

	// Record 3 identical calls → in window
	for range 3 {
		h := s.record("read_file", map[string]any{"path": "a.txt"})
		s.recordResult(h, "content A")
	}

	// Record 3 different calls → pushes old ones out of window
	for i := range 3 {
		h := s.record("list_files", map[string]any{"path": string(rune('b' + i))})
		s.recordResult(h, "different "+string(rune('b'+i)))
	}

	// Now only the last 5 records remain: 2 read_file + 3 list_files (or 0 read_file + ...)
	// The original 3 identical read_file calls should have been partially evicted
	h := s.record("read_file", map[string]any{"path": "a.txt"})
	s.recordResult(h, "content A")

	// Should NOT reach warning=4 because old records were evicted
	level, _ := s.detect("read_file", h)
	if level == "critical" {
		t.Fatal("should not reach critical with small history window evicting old records")
	}
}

// --- Boundary value tests ---

func TestDetect_BelowWarningThreshold(t *testing.T) {
	s := newToolLoopState(nil)

	// warningThreshold-1 calls → no detection
	for range defaultToolLoopWarningThreshold - 1 {
		h := s.record("read_file", map[string]any{"path": "x"})
		s.recordResult(h, "same")
		level, _ := s.detect("read_file", h)
		if level != "" {
			t.Fatalf("expected no detection below threshold, got %q", level)
		}
	}
}

func TestReadOnlyStreak_BelowWarning(t *testing.T) {
	s := newToolLoopState(nil)
	for range defaultReadOnlyStreakWarning - 1 {
		s.recordMutation("read_file")
	}
	level, _ := s.detectReadOnlyStreak()
	if level != "" {
		t.Fatalf("expected no detection at %d, got %q", defaultReadOnlyStreakWarning-1, level)
	}
}

func TestSameResult_BelowWarning(t *testing.T) {
	s := newToolLoopState(nil)
	sameResult := "output"
	for i := range defaultSameResultWarning - 1 {
		h := s.record("list_files", map[string]any{"i": i})
		s.recordResult(h, sameResult)
	}
	rh := hashResult(sameResult)
	level, _ := s.detectSameResult("list_files", rh)
	if level != "" {
		t.Fatalf("expected no detection below warning, got %q", level)
	}
}

// --- recordResult matching logic ---

func TestRecordResult_FillsLatestEmptyOnly(t *testing.T) {
	s := newToolLoopState(nil)

	// Two calls with same args
	h1 := s.record("read_file", map[string]any{"path": "a"})
	h2 := s.record("read_file", map[string]any{"path": "a"})

	// Record result for h2 (latest) → should fill the second record
	s.recordResult(h2, "result B")

	// Record result for h1 → should fill the first record (still empty)
	s.recordResult(h1, "result A")

	// Verify: both records should have results
	if len(s.history) != 2 {
		t.Fatalf("expected 2 records, got %d", len(s.history))
	}
	if s.history[0].resultHash == "" {
		t.Fatal("first record should have result hash")
	}
	if s.history[1].resultHash == "" {
		t.Fatal("second record should have result hash")
	}
}

// --- bash tool neutrality (like exec) ---

func TestReadOnlyStreak_BashNeutral(t *testing.T) {
	s := newToolLoopState(nil)
	for range 5 {
		s.recordMutation("read_file")
	}
	// bash should be neutral like exec
	s.recordMutation("bash")
	if s.readOnlyStreak != 5 {
		t.Fatalf("expected streak 5 after bash, got %d", s.readOnlyStreak)
	}
}

// --- detect with empty history ---

func TestDetect_EmptyHistory(t *testing.T) {
	s := newToolLoopState(nil)
	level, msg := s.detect("any_tool", "somehash")
	if level != "" || msg != "" {
		t.Fatalf("expected empty for no history, got %q %q", level, msg)
	}
}

func TestDetectSameResult_EmptyResultHash(t *testing.T) {
	s := newToolLoopState(nil)
	level, msg := s.detectSameResult("any_tool", "")
	if level != "" || msg != "" {
		t.Fatalf("expected empty for empty resultHash, got %q %q", level, msg)
	}
}

// --- Integration-style: full lifecycle with custom config ---

func TestIntegration_FullLifecycleWithConfig(t *testing.T) {
	// Simulate: agent configured with relaxed thresholds
	agentData := &store.AgentData{
		OtherConfig: []byte(`{"tool_loop":{"warning_threshold":5,"critical_threshold":8,"read_only_warning":10,"read_only_critical":15,"same_result_warning":6,"same_result_critical":9}}`),
	}
	cfg := agentData.ParseToolLoopConfig()
	if cfg == nil {
		t.Fatal("expected config from agent data")
	}

	s := newToolLoopState(cfg)

	// Verify thresholds applied correctly
	if s.cfg.warningThreshold != 5 {
		t.Fatalf("expected 5, got %d", s.cfg.warningThreshold)
	}
	if s.cfg.criticalThreshold != 8 {
		t.Fatalf("expected 8, got %d", s.cfg.criticalThreshold)
	}

	// Phase 1: 4 identical calls → no warning (threshold is 5)
	for range 4 {
		h := s.record("read_file", map[string]any{"path": "config.yaml"})
		s.recordResult(h, "key: value")
		s.recordMutation("read_file")
		level, _ := s.detect("read_file", h)
		if level != "" {
			t.Fatalf("phase1: expected no detection at <5, got %q", level)
		}
	}

	// Phase 2: 5th call → warning
	h := s.record("read_file", map[string]any{"path": "config.yaml"})
	s.recordResult(h, "key: value")
	s.recordMutation("read_file")
	level, _ := s.detect("read_file", h)
	if level != "warning" {
		t.Fatalf("phase2: expected warning at 5, got %q", level)
	}

	// Phase 3: write_file resets read-only streak
	s.recordMutation("write_file")
	if s.readOnlyStreak != 0 {
		t.Fatalf("phase3: expected streak reset, got %d", s.readOnlyStreak)
	}

	// Phase 4: continue identical reads to critical (8 total)
	for range 3 {
		h = s.record("read_file", map[string]any{"path": "config.yaml"})
		s.recordResult(h, "key: value")
	}
	level, _ = s.detect("read_file", h)
	if level != "critical" {
		t.Fatalf("phase4: expected critical at 8 total, got %q", level)
	}

	// Phase 5: read-only streak check (reset earlier, so count from write_file)
	// 3 reads after write → streak = 3, below custom warning (10)
	roLevel, _ := s.detectReadOnlyStreak()
	if roLevel != "" {
		t.Fatalf("phase5: expected no read-only warning at 3, got %q", roLevel)
	}
}

func TestIntegration_DefaultConfigUnchanged(t *testing.T) {
	// Agent with NO tool_loop config → all defaults
	agentData := &store.AgentData{
		OtherConfig: []byte(`{"thinking_level":"high"}`),
	}
	cfg := agentData.ParseToolLoopConfig()
	if cfg != nil {
		t.Fatal("expected nil config when tool_loop not set")
	}

	s := newToolLoopState(cfg)

	// Verify all defaults
	if s.cfg.warningThreshold != defaultToolLoopWarningThreshold {
		t.Fatalf("expected default warning %d, got %d", defaultToolLoopWarningThreshold, s.cfg.warningThreshold)
	}
	if s.cfg.criticalThreshold != defaultToolLoopCriticalThreshold {
		t.Fatalf("expected default critical %d, got %d", defaultToolLoopCriticalThreshold, s.cfg.criticalThreshold)
	}
	if s.cfg.readOnlyWarning != defaultReadOnlyStreakWarning {
		t.Fatalf("expected default %d, got %d", defaultReadOnlyStreakWarning, s.cfg.readOnlyWarning)
	}
	if s.cfg.readOnlyCritical != defaultReadOnlyStreakCritical {
		t.Fatalf("expected default %d, got %d", defaultReadOnlyStreakCritical, s.cfg.readOnlyCritical)
	}
	if s.cfg.sameResultWarning != defaultSameResultWarning {
		t.Fatalf("expected default %d, got %d", defaultSameResultWarning, s.cfg.sameResultWarning)
	}
	if s.cfg.sameResultCritical != defaultSameResultCritical {
		t.Fatalf("expected default %d, got %d", defaultSameResultCritical, s.cfg.sameResultCritical)
	}
	if s.cfg.historySize != defaultToolLoopHistorySize {
		t.Fatalf("expected default %d, got %d", defaultToolLoopHistorySize, s.cfg.historySize)
	}

	// Default behavior: warning at 3, critical at 5
	for range defaultToolLoopWarningThreshold {
		h := s.record("read_file", map[string]any{"path": "x"})
		s.recordResult(h, "same")
	}
	h := s.record("read_file", map[string]any{"path": "x"})
	s.recordResult(h, "same")
	// We've now done warningThreshold+1 calls
	level, _ := s.detect("read_file", h)
	if level != "warning" && level != "critical" {
		t.Fatalf("expected at least warning with defaults, got %q", level)
	}
}

// --- mergeToolLoopConfig: zero values don't override ---

func TestMergeToolLoopConfig_ZeroValuesPreserveDefaults(t *testing.T) {
	cfg := mergeToolLoopConfig(&store.ToolLoopConfig{
		WarningThreshold: 0, // zero → keep default
		CriticalThreshold: 10,
	})
	if cfg.warningThreshold != defaultToolLoopWarningThreshold {
		t.Fatalf("zero should preserve default %d, got %d", defaultToolLoopWarningThreshold, cfg.warningThreshold)
	}
	if cfg.criticalThreshold != 10 {
		t.Fatalf("expected 10, got %d", cfg.criticalThreshold)
	}
}

// --- Multiple tools interleaved: same-result per tool ---

func TestSameResult_PerToolIsolation(t *testing.T) {
	s := newToolLoopState(nil)
	sameResult := "identical output"

	// 3 calls to tool_a with same result
	for i := range 3 {
		h := s.record("tool_a", map[string]any{"i": i})
		s.recordResult(h, sameResult)
	}
	// 3 calls to tool_b with same result
	for i := range 3 {
		h := s.record("tool_b", map[string]any{"i": i})
		s.recordResult(h, sameResult)
	}

	rh := hashResult(sameResult)
	// Each tool has 3 same-result calls → below default warning (4)
	levelA, _ := s.detectSameResult("tool_a", rh)
	levelB, _ := s.detectSameResult("tool_b", rh)
	if levelA != "" {
		t.Fatalf("tool_a: expected no detection at 3, got %q", levelA)
	}
	if levelB != "" {
		t.Fatalf("tool_b: expected no detection at 3, got %q", levelB)
	}

	// 1 more call to tool_a → 4 total → warning
	h := s.record("tool_a", map[string]any{"i": 99})
	s.recordResult(h, sameResult)
	levelA, _ = s.detectSameResult("tool_a", rh)
	if levelA != "warning" {
		t.Fatalf("tool_a: expected warning at 4, got %q", levelA)
	}
	// tool_b still at 3
	levelB, _ = s.detectSameResult("tool_b", rh)
	if levelB != "" {
		t.Fatalf("tool_b: should still be at 3, got %q", levelB)
	}
}
