package workerpool

import (
	"fmt"
	"log"
	"time"
)

type worker[J, R any] struct {
	id   int
	pool *Pool[J, R]
}

func (w *worker[J, R]) work() {
	p := w.pool
	defer p.wg.Done()

	var current J
	// Runs before wg.Done, so the replacement agent is registered before this one leaves.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("agent-%d panicked: %v", w.id, r)
			p.emit(Result[J, R]{WorkerID: w.id, Job: current, Err: fmt.Errorf("agent-%d panicked: %v", w.id, r)})
			time.Sleep(restartDelay)
			log.Printf("agent-%d restarting", w.id)
			p.restartWorker()
		}
	}()

	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.removeChan.Output():
			log.Printf("agent-%d is closing", w.id)
			return
		case msg, ok := <-p.messageChan.Output():
			if !ok {
				return
			}
			current = *msg
			start := time.Now()
			value, err := p.handler.Handle(withWorkerID(p.ctx, w.id), current)
			p.emit(Result[J, R]{
				WorkerID: w.id,
				Job:      current,
				Value:    value,
				Err:      err,
				Duration: time.Since(start),
			})
		}
	}
}
