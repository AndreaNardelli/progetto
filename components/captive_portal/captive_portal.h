#pragma once
#include <stdint.h>
#include "esp_http_server.h"

#ifdef __cplusplus
extern "C" {
#endif

void wifi_captive_portal_esp_idf(void); /* avvia solo il DNS responder */
esp_err_t captive_portal_register_httpd(httpd_handle_t server); /* registra URI sul webserver esistente */

#ifdef __cplusplus
}
#endif