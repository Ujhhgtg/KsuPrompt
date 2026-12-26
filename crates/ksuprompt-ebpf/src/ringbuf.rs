//! Linux `BPF_MAP_TYPE_RINGBUF` userspace mmap consumer.

use anyhow::{Context, Result, bail};
use std::io;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
const BPF_RINGBUF_HDR_SZ: usize = 8;

pub struct RingBuffer {
    fd: RawFd,
    page_size: usize,
    mask: u64,
    consumer_map: *mut libc::c_void,
    producer_map: *mut libc::c_void,
    producer_map_len: usize,
    data_ptr: *const u8,
}

// SAFETY: RingBuffer owns its mmaps exclusively and is polled from a single consumer thread.
unsafe impl Send for RingBuffer {}

impl RingBuffer {
    pub fn new(map_fd: RawFd, ring_size: usize) -> Result<Self> {
        if ring_size == 0 || !ring_size.is_power_of_two() {
            bail!("ringbuf size must be power of two, got {ring_size}");
        }
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        if page_size == 0 || !ring_size.is_multiple_of(page_size) {
            bail!("ringbuf size {ring_size} not page-aligned ({page_size})");
        }

        // Page 0: writable consumer position page.
        let consumer_map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map_fd,
                0,
            )
        };
        if consumer_map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()).context("mmap ringbuf consumer page");
        }

        // Page 1..: read-only producer position page + twice-mapped data pages.
        let producer_map_len = page_size + 2 * ring_size;
        let producer_map = unsafe {
            libc::mmap(
                ptr::null_mut(),
                producer_map_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                map_fd,
                page_size as libc::off_t,
            )
        };
        if producer_map == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::munmap(consumer_map, page_size) };
            return Err(err).context("mmap ringbuf producer+data pages");
        }

        let data_ptr = unsafe { (producer_map as *const u8).add(page_size) };
        Ok(Self {
            fd: map_fd,
            page_size,
            mask: (ring_size as u64) - 1,
            consumer_map,
            producer_map,
            producer_map_len,
            data_ptr,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Consume all currently committed records from the ring buffer without blocking.
    pub fn consume<F>(&mut self, mut on_record: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        let consumer_pos = unsafe { &*(self.consumer_map as *const AtomicU64) };
        let producer_pos = unsafe { &*(self.producer_map as *const AtomicU64) };

        let mut cons = consumer_pos.load(Ordering::Relaxed);
        let mut count = 0usize;

        loop {
            let prod = producer_pos.load(Ordering::Acquire);
            if cons >= prod {
                break;
            }
            let offset = (cons & self.mask) as usize;
            let hdr_ptr = unsafe { self.data_ptr.add(offset) as *const u32 };
            let len_raw = unsafe { ptr::read_volatile(hdr_ptr) };

            if (len_raw & BPF_RINGBUF_BUSY_BIT) != 0 {
                break;
            }
            let data_len = (len_raw & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT)) as usize;
            let rec_len = roundup_len(data_len);
            cons = cons.wrapping_add(rec_len as u64);

            if (len_raw & BPF_RINGBUF_DISCARD_BIT) == 0 {
                let payload = unsafe {
                    std::slice::from_raw_parts(
                        self.data_ptr.add(offset + BPF_RINGBUF_HDR_SZ),
                        data_len,
                    )
                };
                on_record(payload);
                count += 1;
            }

            consumer_pos.store(cons, Ordering::Release);
        }

        count
    }

    /// Poll ringbuf fd for up to `timeout_ms` and consume available records.
    pub fn poll<F>(&mut self, timeout_ms: i32, on_record: F) -> io::Result<usize>
    where
        F: FnMut(&[u8]),
    {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if r < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(self.consume(on_record))
    }
}

impl Drop for RingBuffer {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.producer_map, self.producer_map_len);
            libc::munmap(self.consumer_map, self.page_size);
        }
    }
}

const fn roundup_len(len: usize) -> usize {
    let total = len + BPF_RINGBUF_HDR_SZ;
    (total + 7) & !7
}
