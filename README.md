# CoreShell: Linux Mini Shell in C

## Overview

`CoreShell` is a Linux mini shell implemented in C. It executes standard Unix commands and integrates built-in tools for resource control, output handling, matrix computation, and virtual-memory simulation.

The project emphasizes low-level systems programming through the Unix process model, inter-process communication, command parsing, signal handling, and file descriptor manipulation.
This project focuses on understanding how a Unix shell operates internally rather than re-implementing Bash features in full.
The shell is designed as a modular execution engine that can be extended with additional built-in tools while maintaining a consistent Unix-like interface.

## Core Shell Features

- **External command execution:** runs commands using `fork` + `execvp`
- **Foreground and background modes:** supports background execution with `&`
- **Piping:** supports a single pipe between two commands (`cmd1 | cmd2`)
- **Error redirection:** supports `stderr` redirection with `2> file`
- **Execution monitoring:** shows per-command timing statistics in the prompt and writes runtime logs to a file
- **Input validation:** checks command length, argument count, and spacing format

## Built-in Tools (Shell Subsystems)

- **Dangerous command detection**
  - Loads command patterns from a file at startup
  - Blocks exact dangerous matches and warns on similar command prefixes
- **`rlimit`**
  - `rlimit show [resource]` to display limits
  - `rlimit set ... <command>` to apply per-command limits (`cpu`, `mem`, `fsize`, `nofile`)
- **`my_tee`**
  - Writes stdin to stdout and one or more files
  - Supports append mode with `-a`
- **`mcalc`**
  - Parses matrix literals from command input
  - Performs `ADD` / `SUB` through threaded reduction with `pthread`
- **`vmem`**
  - Runs an in-shell virtual memory simulation from a script file
  - Includes demand paging, LRU page replacement, swap management, and TLB behavior

## Technical Implementation

### Linux System Calls and APIs

The shell uses standard Linux/POSIX primitives, including:

- `fork`, `execvp`, `waitpid` / `wait`
- `pipe`, `dup2`
- `open`, `read`, `write`, `lseek`, `close`
- `setrlimit`, `signal`
- `pthread_create`, `pthread_join`

### Process Model

- The shell itself is a long-running **parent process**
- Each external command runs in a **child process**
- For pipe execution, two child processes are created and connected through a pipe
- Built-in commands are handled inside shell logic (or inside command child flow where relevant)

### Command Parsing Strategy

- Reads a full command line from stdin each loop
- Applies strict input checks (spacing, max length, max argument count)
- Detects special syntax (`|`, `2>`, `&`) and routes execution accordingly
- Dispatches recognized built-ins (`rlimit`, `my_tee`, `mcalc`, `vmem`, `done`) through dedicated handlers

## Execution Flow Architecture

1. **Startup**
   - Load dangerous command list
   - Open execution log file
2. **Interactive loop**
   - Print shell prompt with runtime metrics
   - Read and validate user input
3. **Dispatch**
   - Determine built-in command, regular command, or pipe command
4. **Execute**
   - Configure redirection/background/pipe behavior
   - Fork child process(es), apply limits if requested, execute command(s)
5. **Collect and update state**
   - Wait for foreground process completion
   - Log runtime and refresh prompt statistics

## Build and Run

### Prerequisites

- Linux environment
- `gcc`
- POSIX threads (`pthread`)

### Compile

```bash
gcc -Wall -Wextra -o coreshell ex4.c -pthread
```

### Run

`CoreShell` expects two startup arguments:

1. Path to dangerous commands file
2. Path to execution log file

```bash
./coreshell dangerous_commands.txt exec_times.log
```

## Example Usage

```bash
# External command
ls -l

# Background command
sleep 3 &

# Pipe (single stage)
cat script.txt | wc -l

# Redirect stderr
ls /missing_path 2> errors.txt

# Resource limits
rlimit show
rlimit set cpu=2 mem=128M ls -la

# Tee-style output
echo hello | my_tee out.txt
echo world | my_tee -a out.txt

# Matrix computation
mcalc "(2,2:1,2,3,4)" "(2,2:5,6,7,8)" "ADD"

# Virtual memory simulation
vmem script.txt
```

## Design Decisions

- **Built-in-centric extensions:** advanced behaviors (`vmem`, `mcalc`, `rlimit`, `my_tee`) are integrated directly into shell control flow for predictable behavior.
- **Strict parsing over permissive parsing:** input validation is intentionally conservative to keep execution deterministic and reduce ambiguous cases.
- **Safety layer before execution:** command blocklist checks run before process creation.
- **Runtime observability:** prompt metrics and log output make command performance visible without external tooling.

## Future Improvements

- Multi-stage pipelines (`cmd1 | cmd2 | cmd3`)
- Additional redirection operators (`>`, `>>`, `<`)
- Full job control (`jobs`, `fg`, `bg`)
- More robust quote/escape-aware tokenizer
- Split monolithic source into multiple modules and add unit tests

