package mux

// queue is a FIFO that reuses its backing array, so a queue that keeps
// draining and refilling allocates nothing in steady state.
type queue[T any] struct {
	items []T
	head  int
}

func (q *queue[T]) Len() int { return len(q.items) - q.head }

func (q *queue[T]) Push(v T) {
	if len(q.items) == cap(q.items) && q.head > 0 {
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items, q.head = q.items[:n], 0
	}
	q.items = append(q.items, v)
}

// Front and Back return the first and last items; the queue is not empty.
func (q *queue[T]) Front() T { return q.items[q.head] }
func (q *queue[T]) Back() T  { return q.items[len(q.items)-1] }

// Pop removes the first item; the queue is not empty.
func (q *queue[T]) Pop() T {
	v := q.items[q.head]
	var zero T
	q.items[q.head] = zero
	q.head++
	if q.head == len(q.items) {
		q.items, q.head = q.items[:0], 0
	}
	return v
}
