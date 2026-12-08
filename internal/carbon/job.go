package carbon

// One long job per app, held in memory. Scan, Measure and Verify each build a
// throwaway copy and run the project's own commands, so they take minutes and
// cannot answer inside the request. The route starts the job, answers 202 with
// its first snapshot, and the screen polls GET /api/carbon/job until the state
// is done or error. A second start while one runs is refused with ErrJobRunning
// instead of racing two builds over the same folder and store row.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Job states, as the HTTP contract spells them.
const (
	JobStateRunning = "running"
	JobStateDone    = "done"
	JobStateError   = "error"
)

// Job kinds: the route that started it.
const (
	JobKindScan    = "scan"
	JobKindMeasure = "measure"
	JobKindVerify  = "verify"
)

// JobStep is one stable step id ("detect", "read", "plan", "build", "measure",
// "tests", "smoke") with the plain sentence the job reported at that moment.
type JobStep struct {
	Step   string    `json:"step"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
}

// Job is the state of one app's long job. The newest job per app is kept: a
// finished job stays readable until the next one starts, so the screen can show
// its last steps and its error without a race after the state flips.
type Job struct {
	AppID    int64      `json:"appId"`
	Kind     string     `json:"kind"`
	State    string     `json:"state"`
	Steps    []JobStep  `json:"steps"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
	Error    string     `json:"error,omitempty"`

	// done is closed when the job leaves JobStateRunning. Wait blocks on it;
	// it is unexported because it is process state, not part of the wire shape.
	done chan struct{}
}

// ErrJobRunning is returned by Start when the app already has a running job.
var ErrJobRunning = errors.New("carbon: a job is already running for this app")

var (
	carbonJobsMu sync.Mutex
	carbonJobs   = map[int64]*Job{}
)

// Start runs fn in the background for the app and answers the job's first
// snapshot. fn gets a context detached from the request — the request that
// started the job returns immediately — and a progress callback that appends a
// step every time it is called. A job that returns an error ends in JobStateError
// with that error's text; anything else ends in JobStateDone.
func Start(appID int64, kind string, fn func(ctx context.Context, progress Progress) error) (Job, error) {
	if fn == nil {
		return Job{}, fmt.Errorf("carbon: %s job for app %d has no work to run", kind, appID)
	}
	carbonJobsMu.Lock()
	if current, ok := carbonJobs[appID]; ok && current.State == JobStateRunning {
		snapshot := carbonJobSnapshot(current)
		carbonJobsMu.Unlock()
		return snapshot, ErrJobRunning
	}
	job := &Job{
		AppID:   appID,
		Kind:    kind,
		State:   JobStateRunning,
		Steps:   []JobStep{},
		Started: time.Now().UTC(),
		done:    make(chan struct{}),
	}
	carbonJobs[appID] = job
	snapshot := carbonJobSnapshot(job)
	carbonJobsMu.Unlock()

	go func() {
		err := fn(context.Background(), func(step, detail string) {
			carbonJobsMu.Lock()
			job.Steps = append(job.Steps, JobStep{Step: step, Detail: detail, At: time.Now().UTC()})
			carbonJobsMu.Unlock()
		})
		finished := time.Now().UTC()
		carbonJobsMu.Lock()
		job.Finished = &finished
		if err != nil {
			job.State = JobStateError
			job.Error = err.Error()
		} else {
			job.State = JobStateDone
		}
		close(job.done)
		carbonJobsMu.Unlock()
	}()
	return snapshot, nil
}

// Get answers the newest job for the app, copied so a caller reads one state.
// ok is false when the app never started a job in this process.
func Get(appID int64) (Job, bool) {
	carbonJobsMu.Lock()
	defer carbonJobsMu.Unlock()
	job, ok := carbonJobs[appID]
	if !ok {
		return Job{}, false
	}
	return carbonJobSnapshot(job), true
}

// Wait blocks until the app's newest job finishes and answers its final
// snapshot. A job that ended in JobStateError is answered with its own error;
// the context's error comes back when ctx ends before the job does, and an app
// that never started a job here is an error too. The job's own store writes are
// complete by the time Wait returns.
func Wait(ctx context.Context, appID int64) (Job, error) {
	carbonJobsMu.Lock()
	job, ok := carbonJobs[appID]
	if !ok {
		carbonJobsMu.Unlock()
		return Job{}, fmt.Errorf("carbon: app %d has no job to wait for", appID)
	}
	done := job.done
	carbonJobsMu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
		return Job{}, ctx.Err()
	}

	carbonJobsMu.Lock()
	defer carbonJobsMu.Unlock()
	snapshot := carbonJobSnapshot(job)
	if snapshot.State == JobStateError {
		return snapshot, errors.New(snapshot.Error)
	}
	return snapshot, nil
}

// carbonJobSnapshot copies a job under the registry lock, including its steps:
// the goroutine appends to that slice while a request reads it.
func carbonJobSnapshot(job *Job) Job {
	snapshot := *job
	snapshot.Steps = append([]JobStep{}, job.Steps...)
	if job.Finished != nil {
		finished := *job.Finished
		snapshot.Finished = &finished
	}
	return snapshot
}
