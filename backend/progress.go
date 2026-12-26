package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// Progress prints which sources are running and how far each one is.
type Progress struct {
	mu      sync.Mutex
	out     io.Writer
	start   time.Time
	total   int
	done    int
	running []*task // in start order
}

type task struct {
	p           *Progress
	name        string
	done, total int // total is 0 for single-download sources
}

func NewProgress(out io.Writer, sources int) *Progress {
	return &Progress{out: out, start: time.Now(), total: sources}
}

func (p *Progress) elapsed() string {
	s := int(time.Since(p.start).Seconds())
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

// Start registers a source and returns a context through which it reports steps.
func (p *Progress) Start(ctx context.Context, name string) (context.Context, *task) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := &task{p: p, name: name}
	p.running = append(p.running, t)
	return context.WithValue(ctx, taskKey{}, t), t
}

// Finish prints the result of one source.
func (t *task) Finish(items int, err error) {
	p := t.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = slices.DeleteFunc(p.running, func(x *task) bool { return x == t })
	p.done++
	status := "done"
	switch {
	case err != nil && items == 0:
		status = "FAILED"
	case err != nil:
		status = "partial"
	}
	fmt.Fprintf(p.out, "[%s] (%d/%d) %-7s %-18s %d items\n", p.elapsed(), p.done, p.total, status, t.name, items)
}

// Report prints one status line for everything still running.
func (p *Progress) Report() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.running) == 0 {
		return
	}
	parts := make([]string, len(p.running))
	for i, t := range p.running {
		parts[i] = t.name
		if t.total > 0 {
			parts[i] = fmt.Sprintf("%s %d/%d (%d%%)", t.name, t.done, t.total, t.done*100/t.total)
		}
	}
	fmt.Fprintf(p.out, "[%s] ... %d/%d sources finished | running: %s\n", p.elapsed(), p.done, p.total, strings.Join(parts, ", "))
}

// Watch reports periodically until the returned function is called.
func (p *Progress) Watch(every time.Duration) (stop func()) {
	quit := make(chan struct{})
	ticker := time.NewTicker(every)
	go func() {
		for {
			select {
			case <-quit:
				return
			case <-ticker.C:
				p.Report()
			}
		}
	}()
	return func() {
		ticker.Stop()
		close(quit)
	}
}

type taskKey struct{}

// setSteps and step are no-ops when no progress is attached to the context.
func setSteps(ctx context.Context, total int) {
	if t, ok := ctx.Value(taskKey{}).(*task); ok {
		t.p.mu.Lock()
		defer t.p.mu.Unlock()
		t.done, t.total = 0, total
	}
}

func step(ctx context.Context) {
	if t, ok := ctx.Value(taskKey{}).(*task); ok {
		t.p.mu.Lock()
		defer t.p.mu.Unlock()
		t.done++
	}
}
