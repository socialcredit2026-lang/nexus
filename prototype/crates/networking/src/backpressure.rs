//! Bounded FIFO queue enforcing explicit memory backpressure under flood conditions.

use crate::error::NetworkError;
use std::collections::VecDeque;

pub struct BoundedQueue<T> {
    capacity: usize,
    items: VecDeque<T>,
}

impl<T> BoundedQueue<T> {
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0, "BoundedQueue capacity must be > 0");
        Self {
            capacity,
            items: VecDeque::new(),
        }
    }

    pub fn try_push(&mut self, item: T) -> Result<(), NetworkError> {
        if self.items.len() >= self.capacity {
            return Err(NetworkError::QueueFull(self.capacity));
        }
        self.items.push_back(item);
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
