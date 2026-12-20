#pragma once

#include <base/cap.h>

struct terminal;

/* Pass the terminal capability to init and serve it indefinitely. */
int terminal_server_run(struct terminal* terminal, process_id_t init, cap_id_t ready);
