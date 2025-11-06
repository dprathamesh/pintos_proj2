#include "userprog/syscall.h"
#include <stdio.h>
#include <syscall-nr.h>
#include <string.h>
#include "threads/interrupt.h"
#include "threads/thread.h"
#include "threads/vaddr.h"
#include "devices/shutdown.h"
#include "filesys/filesys.h"
#include "filesys/file.h"
#include "userprog/process.h"
#include "devices/input.h"
#include "threads/malloc.h"
#include "userprog/pagedir.h"
#include "threads/synch.h"

/* File descriptor structure */
struct file_descriptor
{
  int fd;
  struct file *file;
  struct list_elem elem;
};

static void syscall_handler (struct intr_frame *);
static void check_user_ptr (const void *ptr);
static struct file_descriptor *get_file_descriptor (int fd);
static int allocate_fd (void);
static void check_buffer (const void *buffer, unsigned size);

/* Global file system lock */
static struct lock filesys_lock;

void
syscall_init (void)
{
  intr_register_int (0x30, 3, INTR_ON, syscall_handler, "syscall");
  lock_init (&filesys_lock);
}

/* Check if a user pointer is valid */
static void
check_user_ptr (const void *ptr)
{
  if (ptr == NULL || !is_user_vaddr (ptr) ||
      pagedir_get_page (thread_current()->pagedir, ptr) == NULL)
    {
      printf ("%s: exit(-1)\n", thread_current()->name);
      thread_exit ();
    }
}

/* Check if buffer is valid */
static void
check_buffer (const void *buffer, unsigned size)
{
  unsigned i;
  char *buf = (char *) buffer;
  for (i = 0; i < size; i++)
    {
      check_user_ptr ((const void *) (buf + i));
    }
}

/* Get file descriptor from current thread's list */
static struct file_descriptor *
get_file_descriptor (int fd)
{
  struct thread *t = thread_current ();
  struct list_elem *e;

  for (e = list_begin (&t->file_descriptors);
       e != list_end (&t->file_descriptors);
       e = list_next (e))
    {
      struct file_descriptor *f = list_entry (e, struct file_descriptor, elem);
      if (f->fd == fd)
        return f;
    }
  return NULL;
}

/* Allocate a new file descriptor */
static int
allocate_fd (void)
{
  static int next_fd = 2;  /* 0 and 1 are reserved for stdin/stdout */
  return next_fd++;
}

static void
syscall_handler (struct intr_frame *f)
{
  int *esp = (int *)f->esp;

  check_user_ptr (esp);

  int syscall_number = *esp;

  switch (syscall_number)
    {
    case SYS_HALT:
      shutdown_power_off ();
      break;

    case SYS_EXIT:
      check_user_ptr (esp + 1);
      {
        int status = *(esp + 1);
        struct thread *cur = thread_current ();
        if (cur->cp != NULL)
          cur->cp->exit_status = status;
        printf ("%s: exit(%d)\n", cur->name, status);
        thread_exit ();
      }
      break;

    case SYS_EXEC:
      check_user_ptr (esp + 1);
      check_user_ptr ((void *)*(esp + 1));
      {
        const char *cmd_line = (const char *)*(esp + 1);
        lock_acquire (&filesys_lock);
        f->eax = process_execute (cmd_line);
        lock_release (&filesys_lock);
      }
      break;

    case SYS_WAIT:
      check_user_ptr (esp + 1);
      {
        int pid = *(esp + 1);
        f->eax = process_wait (pid);
      }
      break;

    case SYS_CREATE:
      check_user_ptr (esp + 1);
      check_user_ptr (esp + 2);
      check_user_ptr ((void *)*(esp + 1));
      {
        const char *file = (const char *)*(esp + 1);
        unsigned initial_size = *(esp + 2);
        lock_acquire (&filesys_lock);
        f->eax = filesys_create (file, initial_size);
        lock_release (&filesys_lock);
      }
      break;

    case SYS_REMOVE:
      check_user_ptr (esp + 1);
      check_user_ptr ((void *)*(esp + 1));
      {
        const char *file = (const char *)*(esp + 1);
        lock_acquire (&filesys_lock);
        f->eax = filesys_remove (file);
        lock_release (&filesys_lock);
      }
      break;

    case SYS_OPEN:
      check_user_ptr (esp + 1);
      check_user_ptr ((void *)*(esp + 1));
      {
        const char *file = (const char *)*(esp + 1);
        lock_acquire (&filesys_lock);
        struct file *fp = filesys_open (file);
        lock_release (&filesys_lock);
        
        if (fp == NULL)
          {
            f->eax = -1;
          }
        else
          {
            struct file_descriptor *fd_struct = malloc (sizeof (struct file_descriptor));
            if (fd_struct == NULL)
              {
                file_close (fp);
                f->eax = -1;
              }
            else
              {
                fd_struct->fd = allocate_fd ();
                fd_struct->file = fp;
                list_push_back (&thread_current ()->file_descriptors, &fd_struct->elem);
                f->eax = fd_struct->fd;
              }
          }
      }
      break;

    case SYS_FILESIZE:
      check_user_ptr (esp + 1);
      {
        int fd = *(esp + 1);
        struct file_descriptor *fd_struct = get_file_descriptor (fd);
        if (fd_struct == NULL)
          {
            f->eax = -1;
          }
        else
          {
            lock_acquire (&filesys_lock);
            f->eax = file_length (fd_struct->file);
            lock_release (&filesys_lock);
          }
      }
      break;

    case SYS_READ:
      check_user_ptr (esp + 1);
      check_user_ptr (esp + 2);
      check_user_ptr (esp + 3);
      {
        int fd = *(esp + 1);
        void *buffer = (void *)*(esp + 2);
        unsigned size = *(esp + 3);
        check_buffer (buffer, size);

        if (fd == 0)  /* stdin */
          {
            unsigned i;
            uint8_t *buf = (uint8_t *)buffer;
            for (i = 0; i < size; i++)
              buf[i] = input_getc ();
            f->eax = size;
          }
        else
          {
            struct file_descriptor *fd_struct = get_file_descriptor (fd);
            if (fd_struct == NULL)
              {
                f->eax = -1;
              }
            else
              {
                lock_acquire (&filesys_lock);
                f->eax = file_read (fd_struct->file, buffer, size);
                lock_release (&filesys_lock);
              }
          }
      }
      break;

    case SYS_WRITE:
      check_user_ptr (esp + 1);
      check_user_ptr (esp + 2);
      check_user_ptr (esp + 3);
      {
        int fd = *(esp + 1);
        const void *buffer = (const void *)*(esp + 2);
        unsigned size = *(esp + 3);
        check_buffer (buffer, size);

        if (fd == 1)  /* stdout */
          {
            putbuf (buffer, size);
            f->eax = size;
          }
        else
          {
            struct file_descriptor *fd_struct = get_file_descriptor (fd);
            if (fd_struct == NULL)
              {
                f->eax = -1;
              }
            else
              {
                lock_acquire (&filesys_lock);
                f->eax = file_write (fd_struct->file, buffer, size);
                lock_release (&filesys_lock);
              }
          }
      }
      break;

    case SYS_SEEK:
      check_user_ptr (esp + 1);
      check_user_ptr (esp + 2);
      {
        int fd = *(esp + 1);
        unsigned position = *(esp + 2);
        struct file_descriptor *fd_struct = get_file_descriptor (fd);
        if (fd_struct != NULL)
          {
            lock_acquire (&filesys_lock);
            file_seek (fd_struct->file, position);
            lock_release (&filesys_lock);
          }
      }
      break;

    case SYS_TELL:
      check_user_ptr (esp + 1);
      {
        int fd = *(esp + 1);
        struct file_descriptor *fd_struct = get_file_descriptor (fd);
        if (fd_struct == NULL)
          {
            f->eax = -1;
          }
        else
          {
            lock_acquire (&filesys_lock);
            f->eax = file_tell (fd_struct->file);
            lock_release (&filesys_lock);
          }
      }
      break;

    case SYS_CLOSE:
      check_user_ptr (esp + 1);
      {
        int fd = *(esp + 1);
        struct file_descriptor *fd_struct = get_file_descriptor (fd);
        if (fd_struct != NULL)
          {
            lock_acquire (&filesys_lock);
            file_close (fd_struct->file);
            lock_release (&filesys_lock);
            list_remove (&fd_struct->elem);
            free (fd_struct);
          }
      }
      break;

    default:
      printf ("Unknown system call: %d\n", syscall_number);
      thread_exit ();
      break;
    }
}
