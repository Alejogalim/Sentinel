package carbon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// carbonJobWait polls the registry until the app's job leaves the running state.
func carbonJobWait(t *testing.T, appID int64) Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := Get(appID)
		if !ok {
			t.Fatalf("Get(%d): no job after Start", appID)
		}
		if job.State != JobStateRunning {
			return job
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job for app %d still running after 5s", appID)
	return Job{}
}

func TestJobRunsAndRecordsSteps(t *testing.T) {
	const appID = 900001
	job, err := Start(appID, JobKindScan, func(ctx context.Context, progress Progress) error {
		if ctx == nil {
			t.Error("job context is nil")
		}
		progress("detect", "stack detected: vite")
		progress("plan", "4 items")
		return nil
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if job.AppID != appID || job.Kind != JobKindScan || job.State != JobStateRunning {
		t.Fatalf("first snapshot = %+v", job)
	}
	if job.Steps == nil {
		t.Error("steps must be a list, not nil")
	}
	if job.Finished != nil {
		t.Error("a running job reports no finish time")
	}

	done := carbonJobWait(t, appID)
	if done.State != JobStateDone {
		t.Fatalf("state = %q (%s)", done.State, done.Error)
	}
	if done.Finished == nil || done.Finished.Before(done.Started) {
		t.Fatalf("finished = %v, started = %v", done.Finished, done.Started)
	}
	if len(done.Steps) != 2 || done.Steps[0].Step != "detect" || done.Steps[1].Detail != "4 items" {
		t.Fatalf("steps = %+v", done.Steps)
	}
	if done.Steps[0].At.IsZero() {
		t.Error("a step carries the time it was reported")
	}
}

func TestJobRejectsASecondStartWhileRunning(t *testing.T) {
	const appID = 900002
	started := make(chan struct{})
	release := make(chan struct{})
	if _, err := Start(appID, JobKindMeasure, func(ctx context.Context, progress Progress) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started

	again, err := Start(appID, JobKindScan, func(ctx context.Context, progress Progress) error {
		t.Error("the refused second job must not run")
		return nil
	})
	if !errors.Is(err, ErrJobRunning) {
		t.Fatalf("second Start error = %v, want ErrJobRunning", err)
	}
	if again.State != JobStateRunning || again.Kind != JobKindMeasure {
		t.Fatalf("the conflict answers the running job, got %+v", again)
	}

	close(release)
	if done := carbonJobWait(t, appID); done.State != JobStateDone {
		t.Fatalf("first job = %+v", done)
	}
	// A finished job no longer holds the app: the next start is accepted.
	if _, err := Start(appID, JobKindScan, func(ctx context.Context, progress Progress) error {
		return nil
	}); err != nil {
		t.Fatalf("Start after the job finished: %v", err)
	}
	if done := carbonJobWait(t, appID); done.State != JobStateDone || done.Kind != JobKindScan {
		t.Fatalf("second job = %+v", done)
	}
}

func TestJobErrorKeepsTheMessage(t *testing.T) {
	const appID = 900003
	if _, err := Start(appID, JobKindVerify, func(ctx context.Context, progress Progress) error {
		return errors.New("carbon: project has no build command")
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	done := carbonJobWait(t, appID)
	if done.State != JobStateError {
		t.Fatalf("state = %q, want %q", done.State, JobStateError)
	}
	if !strings.Contains(done.Error, "no build command") {
		t.Fatalf("error = %q", done.Error)
	}
	if done.Finished == nil {
		t.Error("an errored job still finished")
	}
}

func TestJobGetUnknownApp(t *testing.T) {
	if _, ok := Get(999999); ok {
		t.Fatal("Get answered a job for an app that never started one")
	}
}

func TestJobWaitReturnsTheFinishedJob(t *testing.T) {
	const appID = 900004
	started := make(chan struct{})
	release := make(chan struct{})
	if _, err := Start(appID, JobKindVerify, func(ctx context.Context, progress Progress) error {
		close(started)
		<-release
		progress("tests", "done")
		return nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started

	type answer struct {
		job Job
		err error
	}
	answered := make(chan answer, 1)
	go func() {
		job, err := Wait(context.Background(), appID)
		answered <- answer{job, err}
	}()

	select {
	case got := <-answered:
		t.Fatalf("Wait answered while the job was running: %+v (%v)", got.job, got.err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)

	select {
	case got := <-answered:
		if got.err != nil {
			t.Fatalf("Wait: %v", got.err)
		}
		if got.job.State != JobStateDone || got.job.Kind != JobKindVerify {
			t.Fatalf("Wait answered %+v", got.job)
		}
		if len(got.job.Steps) != 1 || got.job.Steps[0].Step != "tests" {
			t.Fatalf("steps = %+v", got.job.Steps)
		}
		if got.job.Finished == nil {
			t.Error("a finished job reports its finish time")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Wait never returned after the job finished")
	}
}

func TestJobWaitAnswersTheJobError(t *testing.T) {
	const appID = 900005
	if _, err := Start(appID, JobKindMeasure, func(ctx context.Context, progress Progress) error {
		return errors.New("carbon: project has no build command")
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	job, err := Wait(context.Background(), appID)
	if err == nil || !strings.Contains(err.Error(), "no build command") {
		t.Fatalf("Wait error = %v, want the job's error", err)
	}
	if job.State != JobStateError || job.Error == "" {
		t.Fatalf("Wait answered %+v, want the errored job", job)
	}
}

func TestJobWaitStopsWithTheContext(t *testing.T) {
	const appID = 900006
	started := make(chan struct{})
	release := make(chan struct{})
	if _, err := Start(appID, JobKindScan, func(ctx context.Context, progress Progress) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Wait(ctx, appID); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait error = %v, want context.Canceled", err)
	}
	close(release)
	carbonJobWait(t, appID)
}

func TestJobWaitUnknownApp(t *testing.T) {
	if _, err := Wait(context.Background(), 999998); err == nil {
		t.Fatal("Wait answered for an app that never started a job")
	}
}
