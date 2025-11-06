#ifndef USERPROG_PROCESS_H
#define USERPROG_PROCESS_H

#include "threads/thread.h"

tid_t process_execute (const char *file_name);
int process_wait (tid_t);
void process_exit (void);
void process_activate (void);

struct child_process
{
  tid_t tid;                      /* Child's thread ID */
  int exit_status;                /* Child's exit status */
  bool exited;                    /* Whether child has exited */
  bool waited_on;                 /* Whether parent has waited */
  bool load_success;
  struct semaphore wait_sema;     /* Semaphore for waiting */
  struct semaphore load_sema; 
  struct list_elem elem;          /* List element */
};

#endif /* userprog/process.h */
