package com.packetanalyzer.concurrent;

import java.time.Duration;
import java.util.LinkedList;
import java.util.Optional;
import java.util.Queue;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

public class ThreadSafeQueue<T> {
    private final Queue<T> queue = new LinkedList<>();
    private final ReentrantLock lock = new ReentrantLock();
    private final Condition notEmpty = lock.newCondition();
    private final Condition notFull = lock.newCondition();
    private final int maxSize;
    private boolean shutdown;

    public ThreadSafeQueue() {
        this(10_000);
    }

    public ThreadSafeQueue(int maxSize) {
        this.maxSize = maxSize;
    }

    public void push(T item) {
        lock.lock();
        try {
            while (queue.size() >= maxSize && !shutdown) {
                notFull.await();
            }
            if (shutdown) {
                return;
            }
            queue.add(item);
            notEmpty.signal();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        } finally {
            lock.unlock();
        }
    }

    public boolean tryPush(T item) {
        lock.lock();
        try {
            if (queue.size() >= maxSize || shutdown) {
                return false;
            }
            queue.add(item);
            notEmpty.signal();
            return true;
        } finally {
            lock.unlock();
        }
    }

    public Optional<T> pop() {
        lock.lock();
        try {
            while (queue.isEmpty() && !shutdown) {
                notEmpty.await();
            }
            if (queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.remove();
            notFull.signal();
            return Optional.of(item);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } finally {
            lock.unlock();
        }
    }

    public Optional<T> popWithTimeout(Duration timeout) {
        lock.lock();
        try {
            if (queue.isEmpty() && !shutdown) {
                long nanos = timeout.toNanos();
                while (queue.isEmpty() && !shutdown && nanos > 0) {
                    nanos = notEmpty.awaitNanos(nanos);
                }
            }
            if (queue.isEmpty()) {
                return Optional.empty();
            }
            T item = queue.remove();
            notFull.signal();
            return Optional.of(item);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } finally {
            lock.unlock();
        }
    }

    public boolean empty() {
        lock.lock();
        try {
            return queue.isEmpty();
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try {
            return queue.size();
        } finally {
            lock.unlock();
        }
    }

    public void shutdown() {
        lock.lock();
        try {
            shutdown = true;
            notEmpty.signalAll();
            notFull.signalAll();
        } finally {
            lock.unlock();
        }
    }

    public boolean isShutdown() {
        lock.lock();
        try {
            return shutdown;
        } finally {
            lock.unlock();
        }
    }
}