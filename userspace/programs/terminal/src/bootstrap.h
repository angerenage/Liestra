#pragma once

#include <stdbool.h>

#include <base/cap.h>
#include <base/channel.h>

#define TERMINAL_SERVICE_OBJECT_ID 1u

/* Publish the terminal and pass a directly delegated grant to init. */
bool terminal_publish_ready(
		channel_id_t endpoint, process_id_t self, process_id_t init, cap_id_t ready, cap_id_t* out_service);
