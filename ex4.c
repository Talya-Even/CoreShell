#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdbool.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <signal.h>
#include <pthread.h>
#include <limits.h>

#define MY_MAX_INPUT 1025  // include '\0'
#define MAX_ARG 6
#define BUF_SIZE 1024


void sigchld_handler(int signum) {
  (void)signum;
  while (waitpid(-1, NULL, WNOHANG) > 0);
}

void sig_handler(int signum) {
  switch (signum) {
    case SIGXCPU:
      printf("CPU time limit exceeded!\n");
      break;
    case SIGXFSZ:
      printf("File size limit exceeded!\n");
      break;
    case SIGSEGV:
    case SIGBUS:
      printf("Memory allocation failed!\n");
      break;
    default:
      printf("Terminated by signal: %s\n", strsignal(signum));
      break;
  }
  fflush(stdout);
  _exit(1);
}

// rlimit
enum ResourceType { CPU = 0, MEM, FSIZE, NOFILE };

typedef struct {
  int is_set;
  struct rlimit limit;
} resourceLimit;

resourceLimit last_set_limits[4]= {0}; // just for reading


int dangerous_count = 0; // number of dangerous commands in the input array
int cmd_num = 0;
int dang_cmd_blocked = 0, total_dang_cmd = 0;
double last_time = 0, total_time = 0, min_time = -1, max_time = 0, avg_time = 0;




/*=======================================*
*                                        *
*             VMEM STRUCTS               *
*                                        *
*========================================*/
typedef struct {
  int V;
  int D;
  int P;
  int frame_swap;
} page_descriptor;

typedef struct {
  int page_number;
  int frame_number;
  int valid;
  int timestamp;
} tlb_entry;

typedef struct {
  int frame_number;
  int page_number;
  int timestamp;
} frame_info;

typedef struct {
  int is_free; // 0- is free, 1- else
  int page_number;
} swap_block_info;


typedef struct sim_database {
  page_descriptor* page_table;
  int swapfile_fd;
  int program_fd;
  char* main_memory;
  int text_size;
  int data_size;
  int bss_size;
  int heap_stack_size;

  frame_info* frames;
  swap_block_info* swap_blocks;

  tlb_entry* tlb;

  int page_size;
  int num_pages;
  int memory_size;
  int swap_size;
  int num_frames;
  int tlb_size;
} sim_database;

// Global timestamp counter used for LRU replacement policy
int global_time_counter_RAM=0;
int global_time_counter_TLB=0;


/****************************************************
 *                                                  *
 *               VMEM PRINT FUNCTIONS               *
 *                                                  *
 ****************************************************/

/**
 * print_memory - Prints the contents of the main memory (RAM)
 * Shows each frame with its contents in both hex and character format
 */
void print_memory(sim_database* mem_sim) {
    if (!mem_sim || !mem_sim->main_memory) {
        printf("Error: Invalid memory simulation structure\n");
        return;
    }

    printf("=== MAIN MEMORY CONTENTS ===\n");
    printf("Memory size: %d bytes, Page size: %d bytes, Number of frames: %d\n",
           mem_sim->memory_size, mem_sim->page_size, mem_sim->num_frames);

    for (int frame = 0; frame < mem_sim->num_frames; frame++) {
        printf("Frame %d: ", frame);

        // Print hex values
        for (int i = 0; i < mem_sim->page_size; i++) {
            int addr = frame * mem_sim->page_size + i;
            printf("%02X ", (unsigned char)mem_sim->main_memory[addr]);
        }

        printf("| ");

        // Print character representation
        for (int i = 0; i < mem_sim->page_size; i++) {
            int addr = frame * mem_sim->page_size + i;
            char c = mem_sim->main_memory[addr];
            if (c >= 32 && c <= 126) {  // Printable ASCII
                printf("%c", c);
            } else {
                printf(".");
            }
        }
        printf("\n");
    }
    printf("=============================\n\n");
}

/**
 * print_swap - Prints the contents of the swap file
 * Shows each page slot in the swap file
 */
void print_swap(sim_database* mem_sim) {
    if (!mem_sim || mem_sim->swapfile_fd < 0) {
        printf("Error: Invalid swap file\n");
        return;
    }

    printf("=== SWAP FILE CONTENTS ===\n");
    printf("Swap size: %d bytes, Page size: %d bytes, Number of swap pages: %d\n",
           mem_sim->swap_size, mem_sim->page_size, mem_sim->swap_size / mem_sim->page_size);

    int num_swap_pages = mem_sim->swap_size / mem_sim->page_size;
    char* buffer = malloc(mem_sim->page_size);

    if (!buffer) {
        perror("Error allocating buffer for swap reading");
        return;
    }

    for (int page = 0; page < num_swap_pages; page++) {
        // Seek to the beginning of this page in swap file
        if (lseek(mem_sim->swapfile_fd, page * mem_sim->page_size, SEEK_SET) == -1) {
            perror("Error seeking in swap file");
            free(buffer);
            return;
        }

        // Read the page
        ssize_t bytes_read = read(mem_sim->swapfile_fd, buffer, mem_sim->page_size);
        if (bytes_read != mem_sim->page_size) {
            printf("Swap Page %d: [Error reading]\n", page);
            continue;
        }

        printf("Swap Page %d: ", page);

        // Print hex values
        for (int i = 0; i < mem_sim->page_size; i++) {
            printf("%02X ", (unsigned char)buffer[i]);
        }

        printf("| ");

        // Print character representation
        for (int i = 0; i < mem_sim->page_size; i++) {
            char c = buffer[i];
            if (c >= 32 && c <= 126) {  // Printable ASCII
                printf("%c", c);
            } else {
                printf(".");
            }
        }
        printf("\n");
    }

    free(buffer);
    printf("===========================\n\n");
}

/**
 * print_page_table - Prints the page table contents
 * Shows all page descriptors with their flags and frame/swap locations
 */
void print_page_table(sim_database* mem_sim) {
    if (!mem_sim || !mem_sim->page_table) {
        printf("Error: Invalid page table\n");
        return;
    }

    printf("=== PAGE TABLE ===\n");
    printf("Number of pages: %d\n", mem_sim->num_pages);
    printf("Page | V | D | P | Frame/Swap | Segment\n");
    printf("-----|---|---|---|------------|--------\n");

    // Calculate segment boundaries in pages
    int text_pages = (mem_sim->text_size + mem_sim->page_size - 1) / mem_sim->page_size;
    int data_pages = (mem_sim->data_size + mem_sim->page_size - 1) / mem_sim->page_size;
    int bss_pages = (mem_sim->bss_size + mem_sim->page_size - 1) / mem_sim->page_size;

    for (int page = 0; page < mem_sim->num_pages; page++) {
        page_descriptor* pd = &mem_sim->page_table[page];

        // Determine segment type
        const char* segment;
        if (page < text_pages) {
            segment = "TEXT";
        } else if (page < text_pages + data_pages) {
            segment = "DATA";
        } else if (page < text_pages + data_pages + bss_pages) {
            segment = "BSS";
        } else {
            segment = "H/S";  // Heap/Stack
        }

        printf("%4d | %d | %d | %d |", page, pd->V, pd->D, pd->P);

        if (pd->frame_swap == -1) {
            printf("      -    |");
        } else {
            printf("    %4d   |", pd->frame_swap);
        }

        printf(" %s\n", segment);
    }
    printf("==================\n");
    printf("Legend: V=Valid, D=Dirty, P=Permission (1=Read-Only, 0=Read/Write)\n");
    printf("        Frame/Swap: Frame number if in memory (V=1), Swap page if swapped out\n\n");
}

/**
 * print_tlb - Prints the TLB contents (bonus function)
 * Shows all TLB entries with their page->frame mappings
 */
void print_tlb(sim_database* mem_sim) {
    if (!mem_sim || !mem_sim->tlb) {
        printf("TLB not implemented or invalid\n");
        return;
    }

    printf("=== TLB CONTENTS ===\n");
    printf("TLB size: %d entries\n", mem_sim->tlb_size);
    printf("Entry | Valid | Page | Frame | Timestamp\n");
    printf("------|-------|------|-------|----------\n");

    for (int i = 0; i < mem_sim->tlb_size; i++) {
        tlb_entry* entry = &mem_sim->tlb[i];
        printf("  %d   |   %d   |", i, entry->valid);

        if (entry->valid) {
            printf(" %4d | %5d |  %8d\n",
                   entry->page_number, entry->frame_number, entry->timestamp);
        } else {
            printf("   -  |   -   |     -\n");
        }
    }
    printf("====================\n\n");
}


/*................................................................................VMEM FUNCTIONS................................................................................................................*/
sim_database* init_system(char exe_file_name[], char swap_file_name[],
                          int text_size, int data_size, int bss_size, int heap_stack_size) {
  sim_database* mem = malloc(sizeof(sim_database));
  if (!mem) {
    perror("malloc");
    return NULL;
  }

  // save logical sizes
  mem->text_size = text_size;
  mem->data_size = data_size;
  mem->bss_size = bss_size;
  mem->heap_stack_size = heap_stack_size;

  // open input files
  mem->program_fd = open(exe_file_name, O_RDONLY);
  if (mem->program_fd < 0) {
    perror("Error opening program file");
    free(mem);
    return NULL;
  }

  mem->swapfile_fd = open(swap_file_name, O_RDWR | O_CREAT | O_TRUNC, 0666);
  if (mem->swapfile_fd < 0) {
    perror("Error creating/opening swap file");
    close(mem->program_fd);
    free(mem);
    return NULL;
  }

  return mem;
}


void clear_system(sim_database** mem_sim) {
  if (!mem_sim) return;

  sim_database* mem = *mem_sim;

  if (mem->main_memory) free(mem->main_memory);
  if (mem->page_table) free(mem->page_table);
  if (mem->tlb) free(mem->tlb);
  if (mem->frames) free(mem->frames);
  if (mem->swap_blocks) free(mem->swap_blocks);

  if (mem->program_fd >= 0) close(mem->program_fd);
  if (mem->swapfile_fd >= 0) close(mem->swapfile_fd);

  free(mem);
  *mem_sim = NULL;
}


int find_free_or_evict_frame(sim_database* mem_sim, int* evicted_page) {
  int i;

  // 1. Look for a free frame
  for (i = 0; i < mem_sim->num_frames; i++) {
    if (mem_sim->frames[i].page_number == -1) {
      *evicted_page = -1;  // No eviction needed
      return i;
    }
  }

  // 2. No free frame → use LRU (least recently used)
  int lru_frame = 0;
  int min_timestamp = mem_sim->frames[0].timestamp;

  for (i = 1; i < mem_sim->num_frames; i++) {
    if (mem_sim->frames[i].timestamp < min_timestamp) {
      min_timestamp = mem_sim->frames[i].timestamp;
      lru_frame = i;
    }
  }

  *evicted_page = mem_sim->frames[lru_frame].page_number;  // page we need to evict
  return lru_frame;
}

void evict_if_needed(sim_database* mem_sim,
                     int evicted_page,
                     int frame_to_use)
{
  if (evicted_page == -1) return; // No eviction needed

  // invalidate TLB entry for the evicted page
  for (int i = 0; i < mem_sim->tlb_size; i++) {
    if (mem_sim->tlb[i].valid && mem_sim->tlb[i].page_number == evicted_page) {
      mem_sim->tlb[i].valid = 0;
    }
  }

  page_descriptor* pd = &mem_sim->page_table[evicted_page];

  // If the page is dirty, write it to swap
  if (pd->D == 1) {
    // Find free block in swap (first fit)
    int num_swap_blocks = mem_sim->swap_size / mem_sim->page_size;
    int swap_index = -1;
    for (int i = 0; i < num_swap_blocks; i++) {
      if (mem_sim->swap_blocks[i].is_free ==0) {
        swap_index = i;
        break;
      }
    }

    if (swap_index == -1) {
      fprintf(stderr, "Error: No free space in swap to evict page %d\n", evicted_page);
      return;
    }

    // Write to swap
    int offset = swap_index * mem_sim->page_size;
    char* frame_ptr = mem_sim->main_memory + (frame_to_use * mem_sim->page_size);
    if (lseek(mem_sim->swapfile_fd, offset, SEEK_SET) == -1) {
      perror("Error seeking in file");
      return;
    }
       if ( write(mem_sim->swapfile_fd, frame_ptr, mem_sim->page_size) < 0) {
      perror("Error writing to swap file");
      return;
        }

    printf("Page replacement: Evicting page %d to swap\n", evicted_page);

    // Update swap blocks
    mem_sim->swap_blocks[swap_index].is_free = 1;
    mem_sim->swap_blocks[swap_index].page_number = evicted_page;

    // Update page table
    pd->V = 0;
    pd->frame_swap = swap_index;
  }


  else {
    // Page is clean — no need to write to swap
    pd->V = 0;
    // frame_swap stays as-is or set to -1 for clarity
  }

  // Clear the frame entry
  mem_sim->frames[frame_to_use].page_number = -1;
}

void update_tlb(sim_database* mem_sim, int page, int frame) {
  // Check if already exists
  for (int i = 0; i < mem_sim->tlb_size; i++) {
    if (mem_sim->tlb[i].valid && mem_sim->tlb[i].page_number == page) {
      mem_sim->tlb[i].timestamp = global_time_counter_TLB++;
      return;
    }
  }


  int replace_index = -1;
  int min_timestamp = INT_MAX;

// find a place to replace
  for (int i = 0; i < 4; i++) {
    if (!mem_sim->tlb[i].valid) { //valid==0
      replace_index = i;
      break;
    }

    if (mem_sim->tlb[i].timestamp < min_timestamp) {
      min_timestamp = mem_sim->tlb[i].timestamp;
      replace_index = i;
    }
  }

  mem_sim->tlb[replace_index].valid = 1;
  mem_sim->tlb[replace_index].page_number = page;
  mem_sim->tlb[replace_index].frame_number = frame;
  mem_sim->tlb[replace_index].timestamp = global_time_counter_TLB++;

  printf("TLB Updated: Page %d -> Frame %d\n", page, frame);
}

char load(sim_database* mem_sim, int address) {
     // Step 1: Check if address is valid
    int virtual_memory_size = mem_sim->num_pages * mem_sim->page_size;
    if (address < 0 || address >= virtual_memory_size) {
        fprintf(stderr, "Error: Invalid address %d (out of range)\n", address);
        return '-';
    }

    // Step 2: Calculate page number and offset using bitwise
    int offset = address & (mem_sim->page_size - 1);
    int page = address >> __builtin_ctz(mem_sim->page_size);  // log2(page_size)

    page_descriptor* pd = &mem_sim->page_table[page];

  // Step 2.5: TLB lookup
  for (int i = 0; i < mem_sim->tlb_size; i++) {
    tlb_entry* entry = &mem_sim->tlb[i];
    if (entry->valid && entry->page_number == page) {

      if (mem_sim->page_table[page].V == 0) {
        entry->valid = 0;
        break;
      }

      printf("TLB Hit: Page %d -> Frame %d\n", page, entry->frame_number);
      entry->timestamp = global_time_counter_TLB++;

      int physical_address = entry->frame_number * mem_sim->page_size + offset;
      if (mem_sim->main_memory[physical_address] == 0) {
        printf("Value at address %d = 0\n", address);
      }
      else{ printf("Value at address %d = %c\n", address,mem_sim->main_memory[physical_address]);}

      return mem_sim->main_memory[physical_address];
    }
  }
  printf("TLB Miss: Page %d\n", page);

    // Step 3: Page is already in memory
    if (pd->V == 1) {
        int frame = pd->frame_swap;
        int physical_address = frame * mem_sim->page_size + offset;

        update_tlb(mem_sim, page, frame);
        printf("Value at address %d = %c\n", address, mem_sim->main_memory[physical_address]);
        return mem_sim->main_memory[physical_address];
    }

    // Step 4: Page not in memory → Page fault

    // Identify segment
    enum { SEG_TEXT, SEG_DATA, SEG_BSS, SEG_HEAP_STACK } segment;

    int text_pages = (mem_sim->text_size + mem_sim->page_size - 1) / mem_sim->page_size;
    int data_pages = (mem_sim->data_size + mem_sim->page_size - 1) / mem_sim->page_size;
    int bss_pages  = (mem_sim->bss_size  + mem_sim->page_size - 1) / mem_sim->page_size;

    if (page < text_pages) {
        segment = SEG_TEXT;
    } else if (page < text_pages + data_pages) {
        segment = SEG_DATA;
    } else if (page < text_pages + data_pages + bss_pages) {
        segment = SEG_BSS;
    } else {
        segment = SEG_HEAP_STACK;
    }

    // Step 5: Choose a frame to load into
  int evicted_page= -1;
    int frame = find_free_or_evict_frame(mem_sim, &evicted_page); // To be implemented

  if (evicted_page != -1) { // physical memory is full
    evict_if_needed(mem_sim, evicted_page, frame);
  }


  // Calculate pointer to the beginning of the selected physical frame in main memory.
    char* frame_ptr = mem_sim->main_memory + (frame * mem_sim->page_size);

    // Step 6: Decide where to load from
    if (pd->D == 1) {
        // Page is in swap
        int swap_offset = pd->frame_swap * mem_sim->page_size;
        if (lseek(mem_sim->swapfile_fd, swap_offset, SEEK_SET) == -1) {
          perror("Error seeking in file");
          return '-';
        }
        if (read(mem_sim->swapfile_fd, frame_ptr, mem_sim->page_size) < 0) {
          perror("Error reading from file");
          return '-';
        }
        printf("Page fault: Loading page %d from swap\n", page);

      // clear old swap content by writing '-' to that slot
      int block = pd->frame_swap;
      mem_sim->swap_blocks[block].is_free = 0;
      mem_sim->swap_blocks[block].page_number = -1;

    }


    else { // D == 0
         char* type;
        if (segment == SEG_TEXT || segment == SEG_DATA) {
            // Load from program file
            int file_offset;
            if (segment == SEG_TEXT) {
                type = "text";
                file_offset = page * mem_sim->page_size;
            } else {
                type= "data";
                int data_page = page - text_pages;
                file_offset = mem_sim->text_size + data_page * mem_sim->page_size;
            }

            if (lseek(mem_sim->program_fd, file_offset, SEEK_SET) == -1) {
              perror("Error seeking in file");
              return '-';
            }
            if (read(mem_sim->program_fd, frame_ptr, mem_sim->page_size) < 0) {
            perror("Error reading from file");
            return '-';
            }
            printf("Page fault: Loading page %d from program file (%s)\n", page,type);
        }
        else {
            // BSS or Heap/Stack → initialize with zeros
            memset(frame_ptr, 0, mem_sim->page_size);
          if (segment == SEG_BSS) {
            printf("Page fault: Loading page %d from bss\n", page);
          } else {
            printf("Page fault: Loading page %d from heap/stack\n", page);
          }
        }
    }

    // Step 7: Update page table
    pd->V = 1;
    pd->frame_swap = frame;
    // pd->D stays as-is

  // Step 7.5: Update frame tracking info (for LRU)
  mem_sim->frames[frame].page_number = page;
  mem_sim->frames[frame].timestamp = global_time_counter_RAM++;

  // Step 7.6: Update TLB
  global_time_counter_TLB++;
  update_tlb(mem_sim, page, frame);
  if (frame_ptr[offset] == 0) {
    printf("Value at address %d = 0\n", address);
  }
  else {printf("Value at address %d = %c\n", address, frame_ptr[offset]);}

    // Step 8: Return the value
    return frame_ptr[offset];
}


void store(sim_database* mem_sim, int address, char value) {
    // Step 1: Check if address is valid
    int virtual_memory_size = mem_sim->num_pages * mem_sim->page_size;
    if (address < 0 || address >= virtual_memory_size) {
        fprintf(stderr, "Error: Invalid address %d (out of range)\n", address);
        return;
    }

    // Step 2: Calculate page number and offset using bitwise
    int offset = address & (mem_sim->page_size - 1);
    int page = address >> __builtin_ctz(mem_sim->page_size);  // log2(page_size)

   // Step 2.5: TLB lookup
    for (int i = 0; i < mem_sim->tlb_size; i++) {
      tlb_entry* entry = &mem_sim->tlb[i];
      if (entry->valid && entry->page_number == page) {

        if (mem_sim->page_table[page].V == 0) {
          entry->valid = 0;
          break;
        }

        printf("TLB Hit: Page %d -> Frame %d\n", page, entry->frame_number);
        global_time_counter_TLB++;
        entry->timestamp = global_time_counter_TLB;

        int physical_address = entry->frame_number * mem_sim->page_size + offset;
        mem_sim->main_memory[physical_address] = value;

        mem_sim->page_table[page].D = 1;
        mem_sim->frames[entry->frame_number].timestamp = global_time_counter_RAM++;

        printf("Stored value '%c' at address %d\n", value, address);
        return;
      }
    }
    printf("TLB Miss: Page %d\n", page);


    page_descriptor* pd = &mem_sim->page_table[page];

    // Step 3: Check write permission (TEXT is read-only)
    if (pd->P == 1) {
        printf("Page fault: Loading page %d from program file (text)\n", page);
        fprintf(stderr, "Error: Invalid write operation to read-only segment at address %d\n", address);
        return;
    }

  // Step 4: Check if page is already in memory
    if (pd->V == 1) {
      // Page is already in memory → use its frame directly
      int frame = pd->frame_swap;
      int physical_address = frame * mem_sim->page_size + offset;
      mem_sim->main_memory[physical_address] = value;

      pd->D = 1;  // mark dirty
      mem_sim->frames[frame].timestamp = global_time_counter_RAM++;

      update_tlb(mem_sim, page, frame); // tlb
      printf("Stored value '%c' at address %d\n", value, address);
      return;
    }


    if (pd->V == 0) {
        // Page fault → load page into memory
        int evicted_page = -1;
        int frame = find_free_or_evict_frame(mem_sim, &evicted_page);
        if (evicted_page != -1) { // physical memory is full
            evict_if_needed(mem_sim, evicted_page, frame);
        }

        // Identify segment for correct loading
        enum { SEG_TEXT, SEG_DATA, SEG_BSS, SEG_HEAP_STACK } segment;
        int text_pages = (mem_sim->text_size + mem_sim->page_size - 1) / mem_sim->page_size;
        int data_pages = (mem_sim->data_size + mem_sim->page_size - 1) / mem_sim->page_size;
        int bss_pages  = (mem_sim->bss_size  + mem_sim->page_size - 1) / mem_sim->page_size;

        if (page < text_pages) {
            segment = SEG_TEXT;
        } else if (page < text_pages + data_pages) {
            segment = SEG_DATA;
        } else if (page < text_pages + data_pages + bss_pages) {
            segment = SEG_BSS;
        } else {
            segment = SEG_HEAP_STACK;
        }

        char* frame_ptr = mem_sim->main_memory + (frame * mem_sim->page_size);

        if (pd->D == 1) {
            // Load from swap
            int swap_offset = pd->frame_swap * mem_sim->page_size;
            if (lseek(mem_sim->swapfile_fd, swap_offset, SEEK_SET) == -1) {
              perror("Error seeking in file");
              return ;
            }
            if (read(mem_sim->swapfile_fd, frame_ptr, mem_sim->page_size) < 0) {
              perror("Error reading from swap file");
              return;
            }
            printf("Page fault: Loading page %d from swap\n", page);

            // clear old swap block
            int block = pd->frame_swap;
            mem_sim->swap_blocks[block].is_free = 0;
            mem_sim->swap_blocks[block].page_number = -1;
           }

        else { // V==0, D == 0
          char* type;
            // Not dirty → load from program file or zero it
            if (segment == SEG_TEXT || segment == SEG_DATA) {
                int file_offset;
                if (segment == SEG_TEXT) {
                    type = "text";
                    file_offset = page * mem_sim->page_size;
                } else {
                    type= "data";
                    int data_page = page - text_pages;
                    file_offset = mem_sim->text_size + data_page * mem_sim->page_size;
                }

                if (lseek(mem_sim->program_fd, file_offset, SEEK_SET) == -1) {
                  perror("Error seeking in file");
                  return;
                }
                if (read(mem_sim->program_fd, frame_ptr, mem_sim->page_size) < 0) {
                    perror("Error reading from program file");
                    return;
                }
               printf("Page fault: Loading page %d from program file (%s)\n", page,type);
            } else {
                memset(frame_ptr, 0, mem_sim->page_size);
              if (segment == SEG_BSS) {
                printf("Page fault: Loading page %d from bss\n", page);
              } else {
                printf("Page fault: Loading page %d from heap/stack\n", page);
              }
            }
        }

        // Update page table + frame info
        pd->V = 1;
        pd->frame_swap = frame;
        mem_sim->frames[frame].page_number = page;
    }

    // Step 5: Perform the writing
    int frame = pd->frame_swap;
    int physical_address = frame * mem_sim->page_size + offset;
    mem_sim->main_memory[physical_address] = value;

    // Step 6: Mark as dirty and update timestamp
    pd->D = 1;
    mem_sim->frames[frame].timestamp = global_time_counter_RAM++;

   global_time_counter_TLB++;
   update_tlb(mem_sim, page, frame);
   printf("Stored value '%c' at address %d\n", value, address);
}


int run_vmem_simulation(const char* script_name) {
  FILE *script = fopen(script_name, "r");
  if (!script) {
    fprintf(stderr, "Error: Cannot open script file %s\n", script_name);
    return -1;
  }

  char line[1024];

  // reading the init line
  if (!fgets(line, sizeof(line), script)) {
    fclose(script);
    perror("fgets");
    return -1;
  }

  line[strcspn(line, "\r\n")] = '\0';

  char exec_file_name[128], swap_file_name[128];
  int text, data, bss, heap_stack, page_size, num_pages, mem_size, swap_size;
  if (sscanf(line, "%s %s %d %d %d %d %d %d %d %d",
             exec_file_name, swap_file_name,
             &text, &data, &bss, &heap_stack,
             &page_size, &num_pages, &mem_size, &swap_size) != 10) {
    fclose(script);
    fprintf(stderr, "Error: Invalid script format\n");
    return -1;
             }

  sim_database *mem_sim = init_system(exec_file_name, swap_file_name, text, data, bss, heap_stack);
  if (!mem_sim) {
    fclose(script);
    return -1;
  }

  mem_sim->page_size = page_size;
  mem_sim->num_pages = num_pages;
  mem_sim->memory_size = mem_size;
  mem_sim->swap_size = swap_size;
  mem_sim->num_frames = mem_size / page_size;
  mem_sim->tlb_size = 4;

  // swap file
  if (lseek(mem_sim->swapfile_fd, swap_size - 1, SEEK_SET) == -1) {
    perror("Error seeking in file");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }
  if (write(mem_sim->swapfile_fd, "", 1) != 1) {
    perror("Error writing to swap file");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }

  // allocate page_table
  mem_sim->page_table = calloc(mem_sim->num_pages, sizeof(page_descriptor));
  if (!mem_sim->page_table) {
    perror("calloc");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }

  // allocate main_memory
  mem_sim->main_memory = malloc(mem_sim->memory_size);
  if (!mem_sim->main_memory) {
    perror("malloc");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }
  //memset(mem_sim->main_memory, '-', mem_sim->memory_size);


  // allocate TLB
  mem_sim->tlb = calloc(mem_sim->tlb_size, sizeof(tlb_entry));
  if (!mem_sim->tlb) {
    perror("calloc tlb");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }


  // allocate helper structure to track physical memory frames (for LRU, etc.)
  mem_sim->frames = calloc(mem_sim->num_frames, sizeof(frame_info));
  if (!mem_sim->frames) {
    perror("calloc");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }

  // allocate helper structure to manage swap file blocks (used for first-fit allocation)
  mem_sim->swap_blocks = calloc(mem_sim->swap_size / mem_sim->page_size, sizeof(swap_block_info));
  if (!mem_sim->swap_blocks) {
    perror("calloc");
    clear_system(&mem_sim);
    fclose(script);
    return -1;
  }


  //Initialize the page table and main memory
  int text_pages = (text + page_size - 1) / mem_sim->page_size;

  for (int i = 0; i < num_pages; i++) {
    mem_sim->page_table[i].frame_swap = -1;
    mem_sim->page_table[i].P = (i < text_pages) ? 1 : 0;
  }

  for (int i = 0; i < mem_sim->memory_size; i++) {
    mem_sim->main_memory[i] = '-';
  }

  for (int i = 0; i < mem_sim->num_frames; i++) {
    mem_sim->frames[i].frame_number = i;
    mem_sim->frames[i].page_number = -1;
  }

  for (int i = 0; i < mem_sim->swap_size/page_size; i++) {
    // mem_sim->swap_blocks[i].is free= 0;
    mem_sim->swap_blocks[i].page_number= -1;
  }

  //print succsses init massage
  printf("Loaded program \"%s\" with text=%d, data=%d, bss=%d, heap_stack=%d.\n",
       exec_file_name, text, data, bss, heap_stack);


  // Parse and execute each command from the script line-by-line.
  // Supports:
  // - load <address>       → reads a byte from virtual memory
  // - store <address> <c>  → writes a character to virtual memory
  // - print <target>       → prints RAM, swap, or page table state
  // If command does not match any expected format → print error (as required)

  char cmd[64];
  int address;
  char value;


  while (fgets(line, sizeof(line), script)) {
    // Remove trailing newline
    line[strcspn(line, "\r\n")] = 0;

    // load
    if (sscanf(line, "load %d", &address) == 1) {
     load(mem_sim, address);
    }

    //store
    else if (sscanf(line, "store %d %c", &address, &value) == 2) {
      store(mem_sim, address, value);
    }

    //print
    else if (sscanf(line, "print %s", cmd) == 1) {
      if (strcmp(cmd, "ram") == 0) {
         print_memory(mem_sim);
      } else if (strcmp(cmd, "swap") == 0) {
         print_swap(mem_sim);
      } else if (strcmp(cmd, "table") == 0) {
        print_page_table(mem_sim);
      } else if (strcmp(cmd, "tlb") == 0) {
        print_tlb(mem_sim);
      }
      else {
        fprintf(stderr, "Error: Invalid script format\n");
        clear_system(&mem_sim);
        fclose(script);
        return -1;
      }
    }
    else {
      fprintf(stderr, "Error: Invalid script format\n");
      clear_system(&mem_sim);
      fclose(script);
      return -1;
    }
  }

  clear_system(&mem_sim);
  fclose(script);
  return 0;

}


/*................................................................................FUNCTIONS................................................................................................................*/
// print the desired prompt
void print_prompt(){
  avg_time = (cmd_num > 0) ? (total_time / cmd_num) : 0.00000;
  min_time= (min_time < 0) ? 0.00000 : min_time;
  printf("#cmd:%d|#dangerous_cmd_blocked:%d|last_cmd_time:%.5f|avg_time:%.5f|min_time:%.5f|max_time:%.5f>>\n", cmd_num, dang_cmd_blocked, last_time, avg_time, min_time, max_time);
}


// returns 'true' if there are more than two consecutive spaces in the string.
bool has_multiple_spaces(const char *str) {
  bool last_was_space = false;

  while (*str) {
    if (isspace(*str)) {
      if (last_was_space) {
        return true;
      }
      last_was_space = true;
    } else {
      last_was_space = false;
    }
    str++;
  }
  return false;
}

//counts arguments in the command
int counts_arguments(const char *str){

  int count = 0;
  while (*str) {
    if (isspace(*str)) {
      count++;
    }
    str++;
  }

  return count;
}


// reading the "dangerous commands" file into array
char** load_dang_cmd_file(int* numCmd, const char* file_name) {
     FILE* file = fopen(file_name, "r"); //open the file for reading
     if (!file) {
       printf("ERR");
       exit(1);
     }

     // count how much lines we have in the file = count of commands
     int count_cmd = 0;
     char line[MY_MAX_INPUT];

     while(fgets(line, MY_MAX_INPUT , file)) {
       count_cmd++;
     }
     rewind(file);

     // transferring the file to the array
     char** dang_cmd_list= malloc(count_cmd * sizeof(char*));
     if (!dang_cmd_list) {
       perror("malloc");
       exit(1);
     }
     *numCmd = 0;

    while (fgets(line, MY_MAX_INPUT , file)) {
        if (line[0] == '\n' || line[0] == '\0')
          continue;

        if(strcspn(line, "\n") != strlen(line)) { // there is '/n' in the line
            line[strcspn(line, "\n") ] = '\0';
        }
        dang_cmd_list[*numCmd] = strdup(line);
        if(!dang_cmd_list[*numCmd]) {
          perror("malloc");
          exit(1);
        }
        (*numCmd)++;
    }

    fclose(file);
    return dang_cmd_list;
}

// check if the command belong to one of the commands in the list
int is_dangerous_command(const char *cmd,  char** dang_cmd_list, int dangerous_count, int* index) {
  /*return 0  - the command equals completely to dangerous command
           1  - the command similar to dangerous command, but different arguments
          -1  - the command is not danger command */


  for (int i = 0; i < dangerous_count; i++) {
    char* current= dang_cmd_list[i];
    if (current == NULL) {
      continue;
    }
      if (strcmp(cmd, current) == 0) {     //completely equal
        *index = i;
        return 0;
      }


      char cmd_copy[MY_MAX_INPUT];
      char dang_copy[MY_MAX_INPUT];
      strcpy(cmd_copy, cmd);
      strcpy(dang_copy, current);

      char* cmd_first = strtok(cmd_copy, " ");
      char* dang_first = strtok(dang_copy, " ");

      if (cmd_first != NULL && dang_first != NULL && strcmp(cmd_first, dang_first) == 0) {   // same main command

        *index = i;
        return 1;
      }
}
  return -1;
}

// split the command to array
char** split_into_words(const char *str) {

  while (isspace(*str)) {
    str++;
  }

  char **words = malloc(8 * sizeof(char*));  // the name + max 6 arg + last place for NULL
  if (words == NULL) {
    perror("malloc");
    return NULL;
  }

  char *str_copy = strdup(str);
  if (str_copy == NULL) {
    printf("ERR");
    return NULL;
  }
  char *token = strtok(str_copy, " ");

  int index = 0;
  while (token != NULL && index < 7) {
    words[index] = strdup(token);
    if (words[index] == NULL) {
      printf("ERR");
      for (int i = 0; i < index; i++) {
        free(words[i]);
      }
      free(words);
      free(str_copy);
      return NULL;
    }

    index++;
    token = strtok(NULL, " ");
  }

  words[index] = NULL;
  free(str_copy);

  return words;
}


char **split_into_words_dynamic(const char *str) {

  if (!str || strlen(str) == 0) {
    return NULL;
  }

  char *copy = strdup(str);
  if (!copy) {
    perror("strdup");
    return NULL;
  }

  // count how many words we have
  int count = counts_arguments(str)+1;

  // malloc
  char **words = malloc((count+1) * sizeof(char *));
  if (!words) {
    free(copy);
    perror("malloc");
    return NULL;
  }

  // split
  int index = 0;
  char *token = strtok(copy, " ");
  while (token != NULL) {
    words[index] = strdup(token);
    if (!words[index]) {
      for (int i = 0; i < index; i++) free(words[i]);
      free(words);
      free(copy);
      perror("strdup");
      return NULL;
    }
    index++;
    token = strtok(NULL, " ");
  }
  words[index] = NULL;

  free(copy);
  return words;
}


char* rebuild_command(char** cmd_only) {
  if (!cmd_only) return NULL;

  size_t len = 0;


  for (int i = 0; cmd_only[i] != NULL; i++) {
    len += strlen(cmd_only[i]) + 1;
  }

  char* result = malloc(len + 1); // +1 ל־'\0'
  if (!result) {
    perror("malloc");
    return NULL;
  }

  result[0] = '\0';

  for (int i = 0; cmd_only[i] != NULL; i++) {
    strcat(result, cmd_only[i]);
    if (cmd_only[i + 1] != NULL)
      strcat(result, " ");
  }

  return result;
}


// returns True if the command is correct in terms of spaces
bool check_space_pipe_cmd(const char* checkPipe, const char* cmd){

  int index = checkPipe - cmd;

  if (index == 0 || cmd[index + 1] == '\0') {  // | is no in the beginning or the end
    printf("ERR\n");
    return false;;
  }

  char left= cmd[index -1];
  char right= cmd[index +1];

  if (!isspace(left) || !isspace(right)) {
    printf("ERR_SPACE\n");
    return false;;
  }

  return true;
}



// a free function could free 1 command or 2,
void free_resources(char** cmd1,int countArg1, char** cmd2, int countArg2, char** dang_array, FILE* log_fp) {

  if (cmd1 != NULL) {
    for (int i = 0; cmd1[i] != NULL; i++) {
      free(cmd1[i]);
    }
    free(cmd1);
  }

  if (cmd2 != NULL) {
    for (int i = 0; cmd2[i] != NULL; i++) {
      free(cmd2[i]);
    }
    free(cmd2);
  }

  if (dang_array != NULL) {
    for (int i = 0; i < dangerous_count; i++) {
      free(dang_array[i]);
    }
    free(dang_array);
  }

  if (log_fp != NULL) {
    fclose(log_fp);
  }
}



// Returns true if it succeeded, else false
bool run_my_tee(char** args, int countFile) {
  bool append = false;
  int start_index = 1;

  if (strcmp(args[1], "-a") == 0) {
    append = true;
    start_index = 2;
    countFile--;
  }

  int fds[countFile];
  for (int i = 0; i < countFile; i++) {
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    fds[i] = open(args[start_index + i], flags, 0666);
    if (fds[i] < 0) {
      perror("open");
      for (int j = 0; j < i; j++) {
        close(fds[j]);
      }
      return false;
    }
  }

  // read and write
  char buffer[BUF_SIZE];
  ssize_t bytes_read;

  while ((bytes_read = read(STDIN_FILENO, buffer, BUF_SIZE)) > 0) {
    // write to stdout
    if (write(STDOUT_FILENO, buffer, bytes_read) < 0) {
      perror("write stdout");
      for (int j = 0; j < countFile; j++) {
        close(fds[j]);
      }
      return false;
    }

    // write to each file
    for (int i = 0; i < countFile; i++) {
      if (write(fds[i], buffer, bytes_read) < 0) {
        perror("write file");
        for (int j = 0; j < i; j++) {
          close(fds[j]);
        }
        return false;
      }
    }
  }

  // cleanup
  for (int i = 0; i < countFile; i++) {
    close(fds[i]);
  }

  return true;

}



/*......................................................................RLIMIT COMMAND FUNC: .....................................................................................................................*/

/*  Prints a single resource. Returns -1 if failed  */
int show_rlimit(const char* name,  const resourceLimit* limits, const char* label) {

  if (limits->limit.rlim_cur == RLIM_INFINITY)
    printf("%s: soft=unlimited", label);
  else
    printf("%s: soft=%lu", label, limits->limit.rlim_cur);

  if (limits->limit.rlim_max == RLIM_INFINITY)
    printf(", hard=unlimited\n");
  else
    printf(", hard=%lu\n", limits->limit.rlim_max);

  return 0;
}


// print the resource
void run_rlimit_show(char **args) {
  if (args) {
    if (args[2] == NULL) { // command = "rlimit show"
      show_rlimit("cpu", &last_set_limits[CPU], "CPU time");
      show_rlimit("mem", &last_set_limits[MEM], "Memory");
      show_rlimit("fsize", &last_set_limits[FSIZE], "File size");
      show_rlimit("nofile", &last_set_limits[NOFILE], "Open files");
    }

    else if (strcmp(args[2], "cpu") == 0) {
      show_rlimit("cpu", &last_set_limits[CPU], "CPU time");
    }
    else if (strcmp(args[2], "mem") == 0) {
      show_rlimit("mem", &last_set_limits[MEM], "Memory");
    }
    else if (strcmp(args[2], "fsize") == 0) {
      show_rlimit("fsize", &last_set_limits[FSIZE], "File size");
    }
    else if (strcmp(args[2], "nofile") == 0) {
      show_rlimit("nofile", &last_set_limits[NOFILE], "Open files");
    }
    else {
      printf("Unsupported resource: %s\n", args[2]);
    }
  }
}



rlim_t parse_with_unit(const char *s) {
  if (!s) return 0;

  size_t len = strlen(s);
  rlim_t multiplier = 1;

  // Go backwards to find where the unit suffix starts
  while (len > 0 && isalpha(s[len - 1])) {
    len--;
  }

  // Separate number and unit
  char *number_part = strndup(s, len);
  char *unit_part = strdup(s + len);
  if (!number_part || !unit_part) {
    perror("malloc");
    free(number_part);
    free(unit_part);
    return 0;
  }

  // Determine multiplier based on unit (case insensitive)
  if (strcasecmp(unit_part, "K") == 0 || strcasecmp(unit_part, "KB") == 0) {
    multiplier = 1024;
  } else if (strcasecmp(unit_part, "M") == 0 || strcasecmp(unit_part, "MB") == 0) {
    multiplier = 1024 * 1024;
  } else if (strcasecmp(unit_part, "G") == 0 || strcasecmp(unit_part, "GB") == 0) {
    multiplier = 1024 * 1024 * 1024;
  } else if (strlen(unit_part) > 0) {
    // Unrecognized unit (not empty but also not known)
    fprintf(stderr, "Unknown unit: %s\n", unit_part);
    free(number_part);
    free(unit_part);
    return 0;
  }

  errno = 0;
  rlim_t base = strtoull(number_part, NULL, 10);
  if (errno != 0) {
    perror("strtoull");
    base = 0;
  }

  free(number_part);
  free(unit_part);
  return base * multiplier;
}

/*
 * Auxiliary function
 *
 * Input: arg - a single string like "mem=50M:100M"
 *        limits - array of 4 ResourceLimit structs
 *
 * Output: updates the correct resource slot in limits[]
 *         returns -1 on failure, 0 on success
 */

int parse_resource_argument(const char *arg, resourceLimit* limits) {
    if (!arg) {
      printf("ERR\n");
      return -1;
    }

    // Duplicate the argument string to safely modify it
    char *arg_copy = strdup(arg);
    if (!arg_copy) {
        perror("strdup");
        return -1;
    }

    // Split at '=' to separate resource name and values
    char *eq = strchr(arg_copy, '=');
    if (!eq) {
        free(arg_copy);
        return -1;
    }

    *eq = '\0';
    char *name = arg_copy;
    char *values = eq + 1;

    // Identify resource type
    int type ;
    if (strcmp(name, "cpu") == 0) type = CPU;
    else if (strcmp(name, "mem") == 0) type = MEM;
    else if (strcmp(name, "fsize") == 0) type = FSIZE;
    else if (strcmp(name, "nofile") == 0) type = NOFILE;
    else {
        fprintf(stderr, "Unknown resource type: %s\n", name);
        free(arg_copy);
        return -1;
    }

    // Split values into soft and hard if ':' is present
    char *colon = strchr(values, ':');
    char *soft_str = values;
    char *hard_str = NULL;

    if (colon) {
        *colon = '\0';
        hard_str = colon + 1;
    }

    rlim_t soft = 0, hard = 0;

    // Parse soft limit
   errno=0;
    if (type == MEM || type == FSIZE)
        soft = parse_with_unit(soft_str);
    else
        soft = strtoull(soft_str, NULL, 10);

    if (errno != 0) {
        perror("soft value");
        free(arg_copy);
        return -1;
    }

    // Parse hard limit (or set equal to soft if missing)
    if (hard_str) {
        errno = 0;
        if (type == MEM || type == FSIZE)
            hard = parse_with_unit(hard_str);
        else
            hard = strtoull(hard_str, NULL, 10);

        if (errno != 0) {
            perror("hard value");
            free(arg_copy);
            return -1;
        }
    } else {
        hard = soft;
    }

    // Store results
    limits[type].limit.rlim_cur = soft;
    limits[type].limit.rlim_max = hard;
    limits[type].is_set = 1;

    free(arg_copy);
    return 0;
}



/*  Input: Original command array, resource array

    Output: Updates the resource set as needed,
           and return NULL - if the func failed
           else, return array command
*/
char** run_rlimit_set(char **args, resourceLimit* limits, int* countA) {

  if (!args) {
    printf("ERR\n");
    return NULL;
  }

  int i = 2; // after "rlimit set"
  int cmd_start = -1;

  for (int k = 0; k < 4; k++) {
    limits[k].is_set = 0;
    limits[k].limit.rlim_cur = RLIM_INFINITY;
    limits[k].limit.rlim_max = RLIM_INFINITY;
  }

  while (args[i] != NULL) {
    // if the string contains '=' is a resource
    if (strchr(args[i], '=')) {
      if (parse_resource_argument(args[i], &limits[0]) != 0) {
        return NULL;
      }
    } else {
      cmd_start = i;
      break;
    }
    i++;
  }

  if (cmd_start == -1) {
    printf("ERR\n");
    return NULL;
  }

  memcpy(last_set_limits, limits, sizeof(resourceLimit) * 4); // for "rlimit show"

  // counts arg for the command
  int count = 0;
  while (args[cmd_start + count] != NULL) {
    count++;
  }
  *countA= count;

  // split to array
  char **cmd = malloc((count + 1) * sizeof(char *));
  if (!cmd) {
    perror("malloc");
    return NULL;
  }

  for (int j = 0; j < count; j++) {
    cmd[j] = strdup(args[cmd_start + j]);
    if (!cmd[j]) {
      perror("strdup");
      // free previous
      for (int k = 0; k < j; k++) {
        free(cmd[k]);
      }
      free(cmd);
      return NULL;
    }
  }
  cmd[count] = NULL;


  return cmd;
}



/*
 * Splits a pipe command into left and right command strings,
 * and checks whether either side starts with "rlimit set".
 *
 * Input:
 *   - command: full command string, assumed to contain a valid pipe (e.g., "cmd1 | cmd2")
 * Output:
 *   - left_cmd_str: dynamically allocated string for the left side (caller must free)
 *   - right_cmd_str: dynamically allocated string for the right side (caller must free)
 *
 * Return values:
 *   - 0 → no "rlimit set" found
 *   - 1 → left side starts with "rlimit set"
 *   - 2 → right side starts with "rlimit set"
 *   - 3 → both sides start with "rlimit set"
 *   - -1 → error occurred (invalid input or malloc failure)
 */
int detect_rlimit_set_in_pipe(const char *command, char **left_cmd_str, char **right_cmd_str) {
    if (!command || !left_cmd_str || !right_cmd_str) return -1;

    char *copy = strdup(command);
    if (!copy) {
      perror("strdup");
      return -1;
    }


    // Find the pipe character
    char *pipe_pos = strchr(copy, '|');
    if (!pipe_pos || pipe_pos == copy || *(pipe_pos + 1) == '\0') {
        free(copy);
        printf("ERR\n");
        return -1;
    }

    *(pipe_pos - 1) = '\0';  // null-terminate left side (remove space before '|')
    char *left = copy;
    char *right = pipe_pos + 2; // skip over "| "

    *left_cmd_str = strdup(left);
    *right_cmd_str = strdup(right);

    if (!*left_cmd_str || !*right_cmd_str) {
        free(copy);
        free(*left_cmd_str);
        free(*right_cmd_str);
        perror("strdup");
        return -1;
    }

    int result = 0;

    // Check if left starts with "rlimit set"
    char **left_words = split_into_words_dynamic(left);
    if (left_words && left_words[0] && left_words[1] &&
        strcmp(left_words[0], "rlimit") == 0 &&
        strcmp(left_words[1], "set") == 0) {
        result |= 1;
    }

    // Check if right starts with "rlimit set"
    char **right_words = split_into_words_dynamic(right);
    if (right_words && right_words[0] && right_words[1] &&
        strcmp(right_words[0], "rlimit") == 0 &&
        strcmp(right_words[1], "set") == 0) {
        result |= 2;
    }

    // Free temporary word arrays
    if (left_words) {
        for (int i = 0; left_words[i]; i++) free(left_words[i]);
        free(left_words);
    }

    if (right_words) {
        for (int i = 0; right_words[i]; i++) free(right_words[i]);
        free(right_words);
    }

    free(copy);
    return result;
}



/*...............................................................................MCLAC COMMAND FUNC: ..............................................................................................................*/
typedef struct {
  int rows;
  int cols;
  int* data; // values in row-major order, for example, data = { 1, 2, 3, 4}
} Matrix;

typedef struct {
  Matrix* a;
  Matrix* b;
  Matrix* result;
  char op[4]; // "ADD" or "SUB"
} ThreadArgs;


/**
 * Strips leading and trailing double quotes from a string, if they exist.
 *
 * This function checks whether the input string starts and ends with a double quote (").
 * If so, it removes those quotes in-place by shifting the content of the string.
 * If the string is not properly quoted, the function returns 0 to indicate invalid format.
 *
 * @param str  The input string to modify. Must be mutable and null-terminated.
 *
 * @return 1 if quotes were found and successfully removed, 0 if the format is invalid.
 *
 * Note: This function modifies the original string directly.
 */
int strip_quotes(char* str) {
  size_t len = strlen(str);
  if (len >= 2 && str[0] == '"' && str[len - 1] == '"') {
    memmove(str, str + 1, len - 2);
    str[len - 2] = '\0';
    return 1; // Success
  }
  return 0; // Missing quotes
}


/*
 * Validates the format and dimensions of a list of matrix strings.
 *
 * @param tokens        An array of strings where:
 *                      - tokens[0] = 'mclac'
 *                      - tokens[1] to tokens[countMat] are matrix definitions
 *                      - tokens[countMat + 1] is the operation ("ADD" or "SUB")
 * @param countMat      The number of matrices in the input (excluding "mcalc" and operation).
 * @param rowsM         Output parameter to store the number of matrix rows
 * @param colM          Output parameter to store the number of matrix columns
 *
 * @return 1 if all matrices are valid, have the same dimensions, and the operation is valid.
 *         0 if any format error, dimension mismatch, or invalid operation is detected.
 */
int validate_mcalc_input(char* tokens[], int countMat, int* rowsM, int* colM) {

  if (tokens == NULL || countMat < 2) return 0;

  if (strcmp(tokens[0], "mcalc") != 0) return 0;

  int base_rows = -1, base_cols = -1;

  //foreach martix:
  for (int i = 1; i <= countMat; i++) {
    char* mat = tokens[i];
    int len = strlen(mat);
    if (len < 7 || mat[0] != '(' || mat[len - 1] != ')') {
      return 0;
    }

    // copy: "N,N:a1,....an"
    char buffer[512];
    strncpy(buffer, mat + 1, len - 2);
    buffer[len - 2] = '\0';

    // split to: size and data
    char* size_part = strtok(buffer, ":"); // N,N
    char* data_part = strtok(NULL, ":");   // a1,a2,...an

    if (!size_part || !data_part) {
      return 0;
    }

    // size:
    char* n_str = strtok(size_part, ",");
    char* m_str = strtok(NULL, ",");

    if (!n_str || !m_str) return 0;

    int rows = atoi(n_str);
    int cols = atoi(m_str);

    if (rows <= 0 || cols <= 0) return 0;

    if (i == 1) {
      base_rows = rows;
      base_cols = cols;
    } else {
      if (rows != base_rows || cols != base_cols) {
        return 0;
      }
    }

    // data:
    int expected = rows * cols;
    int actual = 0;

    char* elem = strtok(data_part, ",");
    while (elem != NULL) {
      for (int j = 0; elem[j] != '\0'; j++) {
        if (!isdigit(elem[j]) && !(j == 0 && elem[j] == '-')) {
          return 0;
        }
      }
      actual++;
      elem = strtok(NULL, ",");
    }
    if (actual != expected) {
      return 0;
    }
  }

  // checking operation: SUB / ADD
  char* op = tokens[countMat + 1];
  if (!op || (strcmp(op, "ADD") != 0 && strcmp(op, "SUB") != 0)) {
    return 0;
  }

  *rowsM = base_rows;
  *colM = base_cols;
  return 1;
}


/**
 * Parses a matrix string and creates a Matrix object in memory.
 *
 * Assumes the input string is already validated and in the format:
 * "(rows,cols:v1,v2,...,vN)"
 *
 * @param str     The matrix string to parse (including parentheses and colon).
 * @param rows    The number of rows (already extracted externally).
 * @param cols    The number of columns (already extracted externally).
 *
 * @return A pointer to a dynamically allocated Matrix struct,
 *         or NULL if memory allocation fails or parsing is incomplete.
 *
 * Note: The returned Matrix* must be freed to avoid memory leaks.
 */
Matrix* parse_matrix(const char* str, int rows, int cols) {
  if (!str || rows <= 0 || cols <= 0) return NULL;

  size_t len = strlen(str);
  if (len < 7 || str[0] != '(' || str[len - 1] != ')') return NULL;


  // Remove outer parentheses
  char buffer[512];
  strncpy(buffer, str + 1, len - 2);
  buffer[len - 2] = '\0';

  // Split to size and data
  strtok(buffer, ":");
  char* data_part = strtok(NULL, ":");

  if (!data_part) return NULL;


  int total = rows * cols;
  int* data = malloc(sizeof(int) * total); // [a1,a2,....,an]
  if (!data) {
    perror("malloc");
    return NULL;
  }

  int i = 0;
  char* token = strtok(data_part, ",");
  while (token && i < total) {
    data[i++] = atoi(token);   // data[i] = ai
    token = strtok(NULL, ",");
  }

  if (i != total) {
    free(data);
    return NULL;
  }

  Matrix* mat = malloc(sizeof(Matrix));
  if (!mat) {
    free(data);
    perror("malloc");
    return NULL;
  }

  mat->rows = rows;
  mat->cols = cols;
  mat->data = data;
  return mat;
}


/**
 * Frees a dynamically allocated Matrix and its internal data array.
 *
 * @param m  Pointer to the Matrix to be freed. If NULL, does nothing.
 */
void free_matrix(Matrix* m) {
  if (!m) return;
  free(m->data);
  free(m);
}


/**
 * Adds two matrices of the same dimensions and returns a new matrix.
 *
 * @param a  Pointer to the first matrix
 * @param b  Pointer to the second matrix
 *
 * @return A newly allocated Matrix* containing the result,
 *         or NULL if allocation fails.
 */
Matrix* add_matrices(Matrix* a, Matrix* b) {
  if (!a || !b || a->rows != b->rows || a->cols != b->cols) {
    printf("ERR\n");
    return NULL;
  }

  int total = a->rows * a->cols;
  Matrix* result = malloc(sizeof(Matrix));
  if (!result) {
    perror("malloc");
    return NULL;
  }

  result->rows = a->rows;
  result->cols = a->cols;
  result->data = malloc(sizeof(int) * total);
  if (!result->data) {
    perror("malloc");
    free(result);
    return NULL;
  }

  for (int i = 0; i < total; i++) {
    result->data[i] = a->data[i] + b->data[i];
  }

  return result;
}

/**
 * Subtracts matrix b from matrix a and returns a new matrix.
 *
 * @param a  Pointer to the first matrix
 * @param b  Pointer to the second matrix
 *
 * @return A newly allocated Matrix* containing the result,
 *         or NULL if allocation fails.
 */
Matrix* sub_matrices(Matrix* a, Matrix* b) {
  if (!a || !b || a->rows != b->rows || a->cols != b->cols) {
    printf("ERR\n");
    return NULL;
  }

  int total = a->rows * a->cols;
  Matrix* result = malloc(sizeof(Matrix));
  if (!result) {
    perror("malloc");
    return NULL;
  }

  result->rows = a->rows;
  result->cols = a->cols;
  result->data = malloc(sizeof(int) * total);
  if (!result->data) {
    free(result);
    perror("malloc");
    return NULL;
  }

  for (int i = 0; i < total; i++) {
    result->data[i] = a->data[i] - b->data[i];
  }

  return result;
}


void* matrix_thread_func(void* arg) {
  ThreadArgs* args = (ThreadArgs*)arg;

  if (!args->a || !args->b) {
    args->result = NULL;
    return NULL;
  }

  if (strcmp(args->op, "ADD") == 0) {
    args->result = add_matrices(args->a, args->b);
  } else if (strcmp(args->op, "SUB") == 0) {
    args->result = sub_matrices(args->a, args->b);
  } else {
    printf("Unknown operation: %s\n", args->op);
    args->result = NULL;  // Illegal action just in case
  }

  return NULL;
}


/**
 * Performs a parallel hierarchical reduction (computation tree) on an array of matrices.
 *
 * At each level, pairs of matrices are processed in parallel using pthreads,
 * performing either addition or subtraction as specified by the operation.
 * The result is a single matrix that represents the full reduction of all input matrices.
 *
 * @param matrices   An array of pointers to Matrix structs. Each matrix must have the same dimensions.
 * @param count      The number of matrices in the input array.
 * @param op         The operation to perform: either "ADD" or "SUB".
 *
 * @return A pointer to the resulting Matrix after the reduction.
 *         The caller is responsible for freeing the returned matrix using free_matrix().
 *
 * Note: All intermediate matrices and threads are managed and freed inside the function.
 */
Matrix* compute_tree(Matrix** matrices, int count, const char* op) {

  while (count > 1) {
    int new_count = (count + 1) / 2;  // count of matrices for the next level

    Matrix** next_level = malloc(sizeof(Matrix*) * new_count); //new array with the new matrix
    if (next_level == NULL) {
      return NULL;
    }

    pthread_t* threads = malloc(sizeof(pthread_t) * (count / 2));
    if (threads == NULL) {
      for (int i = 0; i < new_count; i++) {
        free_matrix(next_level[i]);
      }
      free(next_level);
      return NULL;
    }

    ThreadArgs* args = malloc(sizeof(ThreadArgs) * (count / 2));
    if (args == NULL) {
      for (int i = 0; i < new_count; i++) {
        free_matrix(next_level[i]);
      }
      free(next_level);
      free(threads);
      return NULL;
    }

    int thread_index = 0;

    //foreach 2 matrices:
    for (int i = 0; i + 1 < count; i += 2) {
      args[thread_index].a = matrices[i];
      args[thread_index].b = matrices[i + 1];
      args[thread_index].result = NULL;
      strcpy(args[thread_index].op, op);

      pthread_create(&threads[thread_index], NULL, matrix_thread_func, &args[thread_index]);
      thread_index++;
    }

    // Collecting the results
    for (int i = 0; i < thread_index; i++) {
      pthread_join(threads[i], NULL);
      next_level[i] = args[i].result;

    }

    // If there were an odd number of matrices
    int skip_index = -1;
    if (count % 2 == 1) {
      next_level[new_count - 1] = matrices[count - 1];
      skip_index = count - 1;
    }

    // Clean last level
    for (int i = 0; i < count ; i++) {
      if (i != skip_index) {
        free_matrix(matrices[i]);
      }
    }
    free(matrices);
    free(threads);
    free(args);

    // Preparing for the next stage
    matrices = next_level;
    count = new_count;

  }

  return matrices[0];  // final result
}

/**
 * Prints a matrix to stdout in the format (rows,cols:v1,v2,...,vN)
 *
 * @param m  Pointer to the matrix to print.
 */
void print_matrix(Matrix* m) {
  if (!m || !m->data) return;

  printf("(%d,%d:", m->rows, m->cols);
  int total = m->rows * m->cols;
  for (int i = 0; i < total; i++) {
    printf("%d", m->data[i]);
    if (i != total - 1) {
      printf(",");
    }
  }
  printf(")\n");
}


/*..............................................................................................................................................................................................*/
/*............................................................................................MAIN:..................................................................................................*/

int main(int argc, char *argv[]) {
  signal(SIGCHLD, sigchld_handler);

  if(argc != 3){
    printf("ERR");
    exit(1);
  }

  // load dangerous commands
  dangerous_count = 0;
  char **dangerous_cmds = load_dang_cmd_file(&dangerous_count, argv[1]);

  // opens a file for runtimes
  FILE* log_fp = fopen(argv[2], "a");
  if (!log_fp) {
    printf("ERR");
    free_resources(NULL,0, NULL,0, dangerous_cmds, NULL);
    exit(1);
  }




  while(1) {
    print_prompt();

    char command[MY_MAX_INPUT+1]; //one more place to check the command length

    if(!fgets(command, MY_MAX_INPUT+1, stdin)){
      printf("ERR\n");
      continue;
    }
    command[strcspn(command, "\n")] = '\0';

    // empty line
    if( strlen(command) == 1 && command[0] == '\0'){
      printf("ERR\n");
      continue;
    }

    // command = "done"
    if(strcmp(command, "done") == 0) {
      printf("%d", total_dang_cmd);

      //free
      free_resources(NULL, 0, NULL,0,  dangerous_cmds, log_fp);
      exit(0);
    }


    /*-------------------------------------------------------------- 'MCLAC' COMMAND ------------------------------------------------------------------------------- */

    //checking if is "mclac" command:
    if (strncmp(command, "mcalc", 5) == 0 &&
        (command[5] == ' ' || command[5] == '\t' || command[5] == '\0')) {


      // More than two consecutive spaces
      if(has_multiple_spaces(command)){
        printf("ERR_MAT_INPUT\n");
        continue;
      }

      char** mclac_cmd_array = split_into_words_dynamic(command); // split the command to array
      int countMatrix = counts_arguments(command)-1;       // count how many matrices we have: "xxxx <mat1> ... <matK> xxxx"

      // If there are not at least 2 matrices
      if (countMatrix <= 1) {
        printf("ERR_MAT_INPUT\n");
        free_resources(mclac_cmd_array, 0, NULL,0, NULL, NULL);
        continue;
      }

      // Checking quotation marks
      int valid_quotes = 1;
      for (int i = 1; i <= countMatrix + 1; i++) {
        if (strip_quotes(mclac_cmd_array[i])== 0) {
          valid_quotes = 0;
          break;
        }
      }
      if (valid_quotes ==0) {
        printf("ERR_MAT_INPUT\n");
        free_resources(mclac_cmd_array, 0, NULL,0, NULL, NULL);
        continue;
      }

      // Input integrity check:
      int rows = -1, cols = -1;
      if (validate_mcalc_input(mclac_cmd_array, countMatrix, &rows, &cols) == 0) {
        printf("ERR_MAT_INPUT\n");
        free_resources(mclac_cmd_array, 0, NULL,0, NULL, NULL);
        continue;
      }

      // Creating an array of matrix pointers
      Matrix** matrices = malloc(countMatrix * sizeof(Matrix*));
      if (matrices == NULL) {
        perror("malloc");
        free_resources(mclac_cmd_array, 0, NULL,0, dangerous_cmds, log_fp);
        exit(1);
      }

      for (int i = 0; i < countMatrix; i++) {
        matrices[i] = parse_matrix(mclac_cmd_array[i + 1], rows, cols);  // mclac_cmd_array[0] = "mcalc"

        if (matrices[i] == NULL) {
          for (int j = 0; j < i; j++) {
            free_matrix(matrices[j]);
          }
          free(matrices);
          free_resources(mclac_cmd_array, 0, NULL,0, dangerous_cmds, log_fp);
          exit(1);
        }
      }

      struct timespec start, end;
      clock_gettime(CLOCK_MONOTONIC, &start); // Timer start
      Matrix* result = compute_tree(matrices, countMatrix, mclac_cmd_array[countMatrix+1]);
      clock_gettime(CLOCK_MONOTONIC, &end);   // Timer end

      if (result == NULL) {
        free_resources(mclac_cmd_array, 0, NULL,0, dangerous_cmds, log_fp);
        exit(1);
      }

      // Output
      print_matrix(result);

      //free
      free_matrix(result);
      free_resources(mclac_cmd_array, 0, NULL,0, NULL, NULL);

      // updating the prompt variables
      double elapsed = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;  // [seconds / 10^9]
      cmd_num++;

      last_time = elapsed;
      total_time += last_time;

      if(min_time == 0.0000) min_time = last_time;

      if(last_time < min_time) min_time = last_time;


      if( last_time > max_time ) max_time = last_time;




        }
    /*-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- */
    else{ // if is no "mclac" command

      // check if the command is: vmem <script>
      if (strncmp(command, "vmem ", 5) == 0) {
        if (counts_arguments(command) != 1) {
          printf("Usage: vmem <script_file>\n");
          continue;
        }

        // run simulation
        char* script_name = command + 5;

        struct timespec start, end;
        clock_gettime(CLOCK_MONOTONIC, &start); // Timer start
        int result= run_vmem_simulation(script_name);
        clock_gettime(CLOCK_MONOTONIC, &end);   // Timer end

        global_time_counter_TLB = 0;
        global_time_counter_RAM = 0;

        if (result==0) {
          cmd_num++;

          // updating the prompt variables
          double elapsed = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;  // [seconds / 10^9]

          last_time = elapsed;
          total_time += last_time;

          if(min_time == 0.0000) min_time = last_time;

          if(last_time < min_time) min_time = last_time;


          if( last_time > max_time ) max_time = last_time;
        }

      }
      else{
        // if is no "vmem" command


        // more than two consecutive spaces
        if(has_multiple_spaces(command)){
          printf("ERR_SPACE\n");
          continue;
        }

        //check if the command is: "rlimit set"
        char** check_rlimit = split_into_words_dynamic(command); // split the command to array
        int countWords = counts_arguments(command)+1;            // count words for the free

        if (check_rlimit == NULL) {
          free_resources(NULL,0, NULL,0, dangerous_cmds, log_fp);
          exit(1);
        }

        int count=0;
        resourceLimit limits[4] = {0};
        if (check_rlimit[0] && check_rlimit[1] &&
            strcmp(check_rlimit[0], "rlimit") == 0 && strcmp(check_rlimit[1], "set") == 0) {
          // command = "rlimit set"

          char** cmd_only = run_rlimit_set(check_rlimit, &limits[0], &count);
          if (cmd_only ==  NULL) {
            free_resources(check_rlimit, countWords, NULL,0, dangerous_cmds, log_fp);
            exit(1);
          }

          char* rebuild = rebuild_command(cmd_only);
          if (rebuild == NULL) {
            free_resources(check_rlimit, countWords, NULL,0, dangerous_cmds, log_fp);
            for (int i=0; cmd_only[i]!= NULL; i++) {
              free(cmd_only[i]);
            }
            free(cmd_only);
            exit(1);
          }

          strncpy(command, rebuild, MY_MAX_INPUT);
          command[MY_MAX_INPUT] = '\0';


          for (int i=0; cmd_only[i]!= NULL; i++) {
            free(cmd_only[i]);
          }
          free(cmd_only);
          rebuild = NULL;
            }

        free_resources(check_rlimit, countWords, NULL,0, NULL, NULL);


        /*-------------------------------------------------------------- PIPE: ------------------------------------------------------------------------------- */

        // check if it's a pipe command:

        char* checkPipe = strchr(command, '|');
        if (checkPipe != NULL) {
          //is a pipe command
          if (!check_space_pipe_cmd(checkPipe, command)) {
            continue;
          }


          char* left_cmd= NULL;
          char* right_cmd= NULL;

          char **argsLeft = NULL;
          char **argsRight = NULL;

          resourceLimit limitsL[4] = {0};
          resourceLimit limitsR[4] = {0};

          // check if is "rlimit set" command
          int checkLR= detect_rlimit_set_in_pipe(command, &left_cmd, &right_cmd);
          if (checkLR == -1) {
            free_resources(argsLeft, 0, argsRight,0, dangerous_cmds, log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }

          int countArg1= counts_arguments(left_cmd);
          int countArg2= counts_arguments(right_cmd);

          argsLeft= split_into_words(left_cmd);
          argsRight= split_into_words(right_cmd);
          if (argsLeft==NULL || argsRight==NULL) {
            free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
            if (checkLR >0 ) {
              free(left_cmd);
              free(right_cmd);
            }
            exit(1);
          }


          char **temp1 = argsLeft;
          char **temp2 = argsRight;

          if (checkLR > 0) {
            int countL =0, countR=0 ;

            if (checkLR == 3) {
              char**  cmd_onlyL = run_rlimit_set(temp1, &limitsL[0], &countL); // Intentional release of temp1 below – not a leak.
              char**  cmd_onlyR= run_rlimit_set(temp2, &limitsR[0], &countR); // Intentional release of temp2 below – not a leak.

              if (!cmd_onlyL || !cmd_onlyR) {
                free_resources(temp1, 0, temp2,0, dangerous_cmds, log_fp);
                free(left_cmd);
                free(right_cmd);
                exit(1);
              }

              free_resources(temp1, countArg1+1, temp2, countArg2+1, NULL, NULL);

              argsLeft= cmd_onlyL;
              argsRight= cmd_onlyR;
              countArg1 = countL -1;
              countArg2 = countR -1;
            }

            else if (checkLR == 1) {
              char** cmd_onlyL = run_rlimit_set(temp1, &limitsL[0], &countL);
              if (!cmd_onlyL) {
                free_resources(temp1, 0, argsRight,0, dangerous_cmds, log_fp);
                free(left_cmd);
                free(right_cmd);
                exit(1);
              }

              free_resources(temp1, countArg1+1, temp2, countArg2+1, NULL, NULL);
              argsLeft = cmd_onlyL;
              countArg1 = countL -1;
            }

            else {
              char** cmd_onlyR = run_rlimit_set(temp2, &limitsR[0],  &countR);
              if (!cmd_onlyR) {
                free_resources(temp1, 0, temp2,0, dangerous_cmds, log_fp);
                free(left_cmd);
                free(right_cmd);
                exit(1);
              }

              argsRight = cmd_onlyR;
              countArg2 = countR -1;
            }
          }


          // check if is more than 6 arguments in each
          if(counts_arguments(left_cmd) > MAX_ARG || counts_arguments(right_cmd) > MAX_ARG){ // more than 6 arguments
            printf("ERR_ARGS\n");
            free_resources(argsLeft, 0, argsRight,0, NULL, NULL);
            free(left_cmd);
            free(right_cmd);
            continue;
          }


          // more than 1024 characters
          size_t lengthCmd1 = strlen(left_cmd);
          if( lengthCmd1 > 1024)
          {
            printf("ERR\n");
            free_resources(argsLeft, 0, argsRight,0, NULL, NULL);
            free(left_cmd);
            free(right_cmd);
            continue;
          }

          // more than 1024 characters
          size_t lengthCmd2 = strlen(right_cmd);
          if( lengthCmd2 > 1024)
          {
            printf("ERR\n");
            free_resources(argsLeft, 0, argsRight,0, NULL, NULL);
            free(left_cmd);
            free(right_cmd);
            continue;
          }


          // check if the commands are dangerous commands
          int blocked = 0, warned = 0;
          int indexL = -1, indexR = -1;  // saves the dangerous command's place in the list


          int left_status = is_dangerous_command(left_cmd, dangerous_cmds, dangerous_count, &indexL);
          int right_status = is_dangerous_command(right_cmd, dangerous_cmds, dangerous_count, &indexR);

          if (left_status == 0) {
            printf("ERR: Dangerous command detected (\"%s\"). Execution prevented.\n", dangerous_cmds[indexL]);
            blocked++;
          }
          else if (left_status == 1) {
            printf("WARNING: Command similar to dangerous command (\"%s\"). Proceed with caution\n", dangerous_cmds[indexL]);
            warned++;
          }
          if (right_status == 0) {
            printf("ERR: Dangerous command detected (\"%s\"). Execution prevented.\n", dangerous_cmds[indexR]);
            blocked++;
          }
          else if (right_status == 1) {
            printf("WARNING: Command similar to dangerous command (\"%s\"). Proceed with caution\n", dangerous_cmds[indexR]);
            warned++;
          }

          if (warned > 0 || blocked > 0) total_dang_cmd += warned + blocked;
          if (blocked > 0) {
            dang_cmd_blocked+= blocked;
            free_resources(argsLeft, 0, argsRight,0, NULL, NULL);
            free(left_cmd);
            free(right_cmd);
            continue;
          }



          // check 2> command
          char *err_redirect = strstr(right_cmd, "2>");
          char *stderr_file = NULL;
          if (err_redirect) {
            err_redirect[0] = '\0'; // cut the command
            err_redirect += 2;

            while (isspace(*err_redirect)) err_redirect++;
            if (*err_redirect) {
              stderr_file = strdup(err_redirect); // save the name of the file
            }

            int end = strlen(right_cmd) - 1;
            while (end >= 0 && isspace(right_cmd[end])) {
              right_cmd[end] = '\0';
              end--;
            }
          }


          //  pipe:
          int pipefd[2];
          if (pipe(pipefd) == -1) {
            perror("pipe");
            //free
            free_resources(argsLeft,countArg1+1, argsRight,countArg2+1, dangerous_cmds,log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }

          //  running the first command
          struct timespec start, end;
          clock_gettime(CLOCK_MONOTONIC, &start); // Timer start

          pid_t pid1 = fork();
          if (pid1 == -1) {
            perror("fork");
            //free
            free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }

          if (pid1==0) {
            // child process 1#
            signal(SIGXCPU, sig_handler);
            signal(SIGXFSZ, sig_handler);
            signal(SIGSEGV, sig_handler);
            signal(SIGBUS,  sig_handler);

            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);

            // rlimit show
            if (strcmp(argsLeft[0], "rlimit") == 0 && strcmp(argsLeft[1], "show") == 0) {
              run_rlimit_show(argsLeft);
              free_resources(argsLeft, countArg1, argsRight, 0, dangerous_cmds, log_fp);
              free(left_cmd);
              free(right_cmd);
              exit(0);
            }

            // apply rlimit (left side)
            for (int i = 0; i < 4; i++) {
              if (limitsL[i].is_set) {
                int res_id=0;
                switch (i) {
                  case CPU: res_id = RLIMIT_CPU; break;
                  case MEM: res_id = RLIMIT_AS; break;
                  case FSIZE: res_id = RLIMIT_FSIZE; break;
                  case NOFILE: res_id = RLIMIT_NOFILE; break;
                  default: break;
                }
                if (setrlimit(res_id, &limitsL[i].limit) != 0) {
                  perror("setrlimit (left)");
                  free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
                  free(left_cmd);
                  free(right_cmd);
                  exit(1);
                }
              }
            }

            execvp(argsLeft[0],argsLeft);
            perror("execvp");
            free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }

          //5. running the second command
          pid_t pid2 = fork();
          if (pid2 == -1) {
            perror("fork");
            //free
            free_resources(argsLeft,countArg1+1, argsRight,countArg2+1, dangerous_cmds,log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }
          if (pid2 == 0) {
            //child process 2#
            signal(SIGXCPU, sig_handler);
            signal(SIGXFSZ, sig_handler);
            signal(SIGSEGV, sig_handler);
            signal(SIGBUS,  sig_handler);

            close(pipefd[1]);
            dup2(pipefd[0], STDIN_FILENO);
            close(pipefd[0]);

            // apply rlimit (right side)
            for (int i = 0; i < 4; i++) {
              if (limitsR[i].is_set) {
                int res_id= 0;
                switch (i) {
                  case CPU: res_id = RLIMIT_CPU; break;
                  case MEM: res_id = RLIMIT_AS; break;
                  case FSIZE: res_id = RLIMIT_FSIZE; break;
                  case NOFILE: res_id = RLIMIT_NOFILE; break;
                  default: break;
                }
                if (setrlimit(res_id, &limitsR[i].limit) != 0) {
                  perror("setrlimit (right)");
                  free_resources(argsLeft,countArg1+1, argsRight,countArg2+1, dangerous_cmds,log_fp);
                  free(left_cmd);
                  free(right_cmd);
                  exit(1);
                }
              }
            }


            // 2> command
            if (stderr_file) {
              int fd = open(stderr_file, O_WRONLY | O_CREAT | O_TRUNC, 0666);
              if (fd < 0) {
                perror("open");
                free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
                free(left_cmd);
                free(right_cmd);
                exit(1);
              }
              dup2(fd, STDERR_FILENO);
              close(fd);
            }


            //my_tee command
            if (strcmp(argsRight[0], "my_tee") == 0) {
              bool runTee = run_my_tee(argsRight, countArg2);
              free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
              free(left_cmd);
              free(right_cmd);
              exit(runTee ? 0 : 1);

            }

            execvp(argsRight[0],argsRight);
            perror("execvp");
            free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, dangerous_cmds, log_fp);
            free(left_cmd);
            free(right_cmd);
            exit(1);
          }

          else { //parent process

            close(pipefd[0]);
            close(pipefd[1]);

            int statusL, statusR;
            waitpid(pid1, &statusL, 0);
            waitpid(pid2, &statusR, 0);

            clock_gettime(CLOCK_MONOTONIC, &end);   // Timer end

            // check if the processes exited successfully
            if (WIFEXITED(statusL) && WEXITSTATUS(statusL) == 0 &&   // child 1# success
                WIFEXITED(statusR) && WEXITSTATUS(statusR) == 0)     // child 2# success
            {
              double elapsed = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;  // [seconds / 10^9]
              fprintf(log_fp, "%s : %.5f sec \n", command, elapsed);


              // free
              free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, NULL, NULL);
              free(left_cmd);
              free(right_cmd);
              if (stderr_file) {
                free(stderr_file);
              }


              // updating the prompt variables
              cmd_num++;

              last_time = elapsed;
              total_time += last_time;

              if(min_time == 0.0000){
                min_time = last_time;
              }
              if(last_time < min_time){
                min_time = last_time;
              }

              if( last_time > max_time ){
                max_time = last_time;
              }
            }

            else {
              bool should_exit_shell= true;

              // Left process
              if (WIFEXITED(statusL)) {
                int code = WEXITSTATUS(statusL);
                if (code != 0) {
                  if (limitsL[NOFILE].is_set) {
                    printf("Too many open files!\n");
                    fflush(stdout);
                  } else {
                    fprintf(stderr, "Process exited with status: %d\n", code);
                    fflush(stderr);
                  }
                  should_exit_shell = false;
                }

              }

              else if (WIFSIGNALED(statusL)) {
                should_exit_shell = false;
                int sig = WTERMSIG(statusL);
                switch (sig) {
                  case SIGXCPU:
                    fprintf(stderr, "CPU time limit exceeded!\n"); break;
                  case SIGXFSZ:
                    fprintf(stderr, "File size limit exceeded!\n"); break;
                  case SIGKILL:
                  case SIGSEGV:
                    fprintf(stderr, "Memory allocation failed!\n"); break;
                  default:
                    fprintf(stderr, "Left process terminated by signal: %s\n", strsignal(sig)); break;
                }
              }

              // Right process
              if (WIFEXITED(statusR)) {
                int code = WEXITSTATUS(statusR);
                if (code != 0) {
                  if (limitsR[NOFILE].is_set ) {
                    printf("Too many open files!\n");
                    fflush(stdout);
                  } else {
                    fprintf(stderr, "Process exited with status: %d\n", code);
                    fflush(stderr);
                  }
                  should_exit_shell = false;
                }
              }
              else if (WIFSIGNALED(statusR)) {
                should_exit_shell= false;
                int sig = WTERMSIG(statusR);
                switch (sig) {
                  case SIGXCPU:
                    fprintf(stderr, "CPU time limit exceeded!\n"); break;
                  case SIGXFSZ:
                    fprintf(stderr, "File size limit exceeded!\n"); break;
                  case SIGKILL:
                  case SIGSEGV:
                    fprintf(stderr, "Memory allocation failed!\n"); break;
                  default:
                    fprintf(stderr, "Right process terminated by signal: %s\n", strsignal(sig)); break;
                }
              }

              free_resources(argsLeft, countArg1+1, argsRight, countArg2+1, NULL, NULL);
              free(left_cmd);
              free(right_cmd);
              free(stderr_file);
              if (should_exit_shell) {
                exit(1);
              }
            }
          }
        }



        /*-------------------------------------------------------------------------PIPE END ---------------------------------------------------------------------------------------*/
        /*------------------------------------------------------------------------------------------------------------------------------------------------------------------------*/
        else{

          // if isn't pipe command:

          // more than 1024 characters
          size_t lengthCmd = strlen(command);
          if( lengthCmd > 1024)
          {
            printf("ERR\n");
            continue;
          }


          int countARG= counts_arguments(command);
          if(countARG > MAX_ARG){  // more than 6 arguments
            printf("ERR_ARGS\n");
            continue;
          }


          // check if the command is a dangerous command
          int index = -1; // saves the dangerous command's place in the list
          int check = is_dangerous_command(command, dangerous_cmds, dangerous_count, &index);
          if(check == 0) {
            dang_cmd_blocked++;
            total_dang_cmd++;
            printf("ERR: Dangerous command detected (\"%s\"). Execution prevented.\n", dangerous_cmds[index]);
            continue;
          }
          if(check == 1) {
            total_dang_cmd++;
            printf("WARNING: Command similar to dangerous command (\"%s\"). Proceed with caution\n", dangerous_cmds[index]);
          }


          // chack 2>
          char *err_redirect = strstr(command, "2>");
          char *stderr_file = NULL;
          if (err_redirect) {
            err_redirect[0] = '\0'; // cut the command
            err_redirect += 2;

            while (isspace(*err_redirect)) err_redirect++;
            if (*err_redirect) {
              stderr_file = strdup(err_redirect); // save the name of the file
            }

            int end = strlen(command) - 1;
            while (end >= 0 && isspace(command[end])) {
              command[end] = '\0';
              end--;
            }
          }


          // check if there is '&'
          bool run_in_background = false;

          if (lengthCmd > 0 && command[lengthCmd - 1] == '&') {
            run_in_background = true;
            command[lengthCmd - 1] = '\0';
            // clear more tabs if has
            while (lengthCmd > 1 && isspace(command[lengthCmd - 2])) {
              command[lengthCmd - 2] = '\0';
              lengthCmd--;
            }
          }



          // create a process
          struct timespec start, end;
          char** cmd= split_into_words(command);
          if (cmd == NULL) {
            free_resources(NULL, 0, NULL,0,  dangerous_cmds, log_fp);
            exit(1);
          }


          clock_gettime(CLOCK_MONOTONIC, &start); // Timer start
          pid_t d= fork();
          if (d < 0) {
            perror("fork");
            //free
            free_resources(cmd, countARG, NULL,0,  dangerous_cmds, log_fp);
            exit(1);
          }


          if (d == 0) {
            // child process
            signal(SIGXCPU, sig_handler);
            signal(SIGXFSZ, sig_handler);
            signal(SIGSEGV, sig_handler);
            signal(SIGBUS,  sig_handler);

            // rlimit show
            if (strcmp(cmd[0], "rlimit") == 0 && strcmp(cmd[1], "show") == 0) {
              run_rlimit_show(cmd);
              free_resources(cmd, countARG, NULL, 0, dangerous_cmds, log_fp);
              exit(0);
            }


            // rlimit set
            for (int i = 0; i < 4; i++) {
              if (limits[i].is_set) {
                int res_id = 0;
                switch (i) {
                  case CPU:    res_id = RLIMIT_CPU;    break;
                  case MEM:    res_id = RLIMIT_AS;     break;
                  case FSIZE:  res_id = RLIMIT_FSIZE;  break;
                  case NOFILE: res_id = RLIMIT_NOFILE; break;
                  default:break;
                }
                if (setrlimit(res_id, &limits[i].limit) != 0) {
                  perror("rlimit");
                  free_resources(cmd, countARG, NULL, 0, dangerous_cmds, log_fp);
                  exit(1);
                }
              }
            }


            // 2> command
            if (stderr_file) {
              int fd = open(stderr_file, O_WRONLY | O_CREAT | O_TRUNC, 0666);
              if (fd < 0) {
                perror("open");
                free_resources(cmd, countARG, NULL, 0, dangerous_cmds, log_fp);
                exit(1);
              }
              dup2(fd, STDERR_FILENO);
              close(fd);
            }

            // my_tee command (without a pipe)
            if (strcmp(cmd[0], "my_tee") == 0) {
              bool runTee = run_my_tee(cmd, countARG);
              free_resources(cmd, countARG, NULL, 0, dangerous_cmds, log_fp);
              exit(runTee ? 0 : 1);
            }

            // regular command
            execvp(cmd[0], cmd);
            perror("execvp");
            //free
            free_resources(cmd, countARG, NULL, 0, dangerous_cmds, log_fp);
            exit(1);
          }



          // parent process
          if (!run_in_background){
            int status;
            wait(&status);
            clock_gettime(CLOCK_MONOTONIC, &end);   // Timer end

            // check if the child exited successfully
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
              double elapsed = (double)(end.tv_sec - start.tv_sec) + (double)(end.tv_nsec - start.tv_nsec) / 1e9;  // [seconds / 10^9]
              fprintf(log_fp, "%s : %.5f sec \n", command, elapsed);


              // free
              int words = countARG + 1;
              for (int i = 0; i < words; i++) {
                free(cmd[i]);
              }
              free(cmd);
              free(stderr_file);


              // updating the prompt variables
              cmd_num++;

              last_time = elapsed;
              total_time += last_time;

              if(min_time == 0.0000){
                min_time = last_time;
              }
              if(last_time < min_time){
                min_time = last_time;
              }

              if( last_time > max_time ){
                max_time = last_time;
              }
            }

            else { // execvp failed or the process ended with an error
              bool should_exit_shell = true;

              if (WIFEXITED(status)) {
                int code = WEXITSTATUS(status); // code= exit(code)
                if (code != 0) {
                  if (limits[NOFILE].is_set) {
                    printf("Too many open files!\n");
                    fflush(stdout);
                  } else {
                    fprintf(stderr, "Process exited with status: %d\n", code);
                    fflush(stderr);
                  }
                  should_exit_shell = false;
                }
              }

              else if (WIFSIGNALED(status)) {
                should_exit_shell = false;
                int sig = WTERMSIG(status);
                switch (sig) {
                  case SIGXCPU:
                    fprintf(stderr, "CPU time limit exceeded!\n"); //cpu
                    break;
                  case SIGXFSZ:
                    fprintf(stderr, "File size limit exceeded!\n"); //fsize
                    break;
                  case SIGKILL:
                    fprintf(stderr, "Memory allocation failed!\n"); //mem
                    break;
                  case SIGSEGV:
                    fprintf(stderr, "Memory allocation failed!\n"); //mem
                    break;
                  case RLIMIT_NOFILE:
                    fprintf(stderr, "Too many open files!\n"); //nofile
                  default:
                    fprintf(stderr, "Terminated by signal: %s\n", strsignal(sig));
                    break;
                }

                // free
                free_resources(cmd, countARG, NULL,0, NULL, NULL);
                free(stderr_file);
                if (should_exit_shell) {
                  exit(1);
                }
                continue;
              }
            }
          }
          else { // background
            free_resources(cmd, countARG, NULL,0, NULL, NULL);
            free(stderr_file);
            cmd_num++;
          }
        }
      }
    }
  }
}

