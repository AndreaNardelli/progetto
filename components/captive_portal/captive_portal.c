#include "captive_portal.h"
#include "esp_log.h"
#include "esp_err.h"

#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "captive_portal";

/* ottiene l'IP dell'AP dal main (definito in esp32_nat_router.c) */
extern uint32_t my_ap_ip; // in network order come usi nel progetto

/* helper per ottenere stringa IP */
static void ip4_to_str(uint32_t ip, char *buf, size_t buflen) {
    struct in_addr a;
    a.s_addr = ip;
    if (inet_ntop(AF_INET, &a, buf, buflen) == NULL) {
        strncpy(buf, "0.0.0.0", buflen - 1);
        buf[buflen - 1] = '\0';
    }
}

/* helper per leggere l'header Host in modo sicuro */
static void get_req_host(httpd_req_t *req, char *buf, size_t buflen)
{
    int len = httpd_req_get_hdr_value_len(req, "Host");
    if (len > 0 && (size_t)len < buflen) {
        if (httpd_req_get_hdr_value_str(req, "Host", buf, buflen) != ESP_OK) {
            strncpy(buf, "<err>", buflen);
            buf[buflen-1] = '\0';
        }
    } else {
        strncpy(buf, "<none>", buflen);
        buf[buflen-1] = '\0';
    }
}

/* semplice landing page */
static esp_err_t landing_get_handler(httpd_req_t *req)
{
    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", "/login");
    httpd_resp_send(req, NULL, 0);
    return ESP_OK;
}

/* redirect verso landing (apre CNA) */
static esp_err_t redirect_to_landing(httpd_req_t *req)
{
    char ipbuf[32];
    ip4_to_str(my_ap_ip, ipbuf, sizeof(ipbuf));
    char location[64];
    snprintf(location, sizeof(location), "http://%s/", ipbuf);

    char hostbuf[64];
    get_req_host(req, hostbuf, sizeof(hostbuf));

    ESP_LOGI(TAG, "redirect_to_landing: Host=%s URI=%s -> %s", hostbuf, req->uri, location);

    httpd_resp_set_status(req, "302 Found");
    httpd_resp_set_hdr(req, "Location", location);
    httpd_resp_send(req, NULL, 0);
    return ESP_OK;
}

/* handler per Android/Windows probes che alcuni client aspettano */
static esp_err_t android_windows_probe_handler(httpd_req_t *req)
{
    if (strcmp(req->uri, "/generate_204") == 0) {
        /* Android normally expects 204 when there is internet.
           For captive portal we redirect so OS opens captive UI */
        return redirect_to_landing(req);
    }
    /* other probes -> redirect */
    return redirect_to_landing(req);
}


static esp_err_t apple_probe_handler(httpd_req_t *req)
{
    if (strcasecmp(req->uri, "/hotspot-detect.html") == 0 ||
        strcasecmp(req->uri, "/library/test/success.html") == 0) {
        // Rispondi con "Success" + meta refresh
        const char *resp =
            "<!DOCTYPE html><html><head>"
            "<meta http-equiv=\"refresh\" content=\"0; url=/login\">"
            "</head><body>Success</body></html>";

        httpd_resp_set_type(req, "text/html");
        httpd_resp_send(req, resp, strlen(resp));
        return ESP_OK;
    }
    return redirect_to_landing(req);
}
/* 404 error handler: evita 404 e reindirizza alla landing */
static esp_err_t captive_404_handler(httpd_req_t *req, httpd_err_code_t err)
{
    char hostbuf[64];
    get_req_host(req, hostbuf, sizeof(hostbuf));
    ESP_LOGI(TAG, "404 for URI=%s Host=%s -> redirect to landing", req->uri, hostbuf);
    return redirect_to_landing(req);
}

esp_err_t captive_portal_register_httpd(httpd_handle_t server)
{
    if (server == NULL) {
        ESP_LOGE(TAG, "httpd handle == NULL");
        return ESP_ERR_INVALID_ARG;
    }

    /* registra landing root */
    httpd_uri_t landing = {
        .uri = "/",
        .method = HTTP_GET,
        .handler = landing_get_handler,
        .user_ctx = NULL
    };
    esp_err_t err = httpd_register_uri_handler(server, &landing);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "landing registration: %s", esp_err_to_name(err));
    }

    /* Apple probes */
    const char *apple_paths[] = {
        "/hotspot-detect.html",
        "/success.txt",
        "/library/test/success.html",
        NULL
    };
    for (int i = 0; apple_paths[i]; ++i) {
        httpd_uri_t u = { .uri = apple_paths[i], .method = HTTP_GET, .handler = apple_probe_handler, .user_ctx = NULL };
        if (httpd_register_uri_handler(server, &u) != ESP_OK) {
            ESP_LOGW(TAG, "failed to register apple path %s", apple_paths[i]);
        }
    }

    /* handler per probe Apple/Android/Windows per forzare apertura CNA */
    const char *probe_paths[] = {
        /* Apple */
        "/hotspot-detect.html",
        "/library/test/success.html",
        /* Android / Chrome */
        "/generate_204",
        /* Android vendor */
        "/success.txt",
        /* Windows NCSI */
        "/ncsi.txt",
        "/connecttest.txt",
        "/connecttest",
        NULL
    };
    for (int i = 0; probe_paths[i]; ++i) {
        httpd_uri_t u = { .uri = probe_paths[i], .method = HTTP_GET, .handler = apple_probe_handler, .user_ctx = NULL };
        if (httpd_register_uri_handler(server, &u) != ESP_OK) {
            ESP_LOGW(TAG, "failed to register probe path %s", probe_paths[i]);
        }
    }

    /* registra 404 handler per evitare errori e catturare richieste varie */
    if (httpd_register_err_handler(server, HTTPD_404_NOT_FOUND, captive_404_handler) != ESP_OK) {
        ESP_LOGW(TAG, "failed to register 404 handler");
    }

    ESP_LOGI(TAG, "Registered captive portal handlers on existing httpd");
    return ESP_OK;
}

/* Minimal DNS responder che risponde con un A record = IP AP per qualsiasi query.
   Implementazione minimale: assume query ben formate, solo IPv4 A. */
static void dns_task(void *arg)
{
    int sock;
    struct sockaddr_in si_me, si_other;
    uint8_t buf[512];
    socklen_t slen = sizeof(si_other);

    ESP_LOGI(TAG, "dns_task: starting");

    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "dns_task: socket() failed: %d", sock);
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGI(TAG, "dns_task: socket fd=%d", sock);

    // allow reuse (non obbligatorio ma utile per debug/restart)
    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&si_me, 0, sizeof(si_me));
    si_me.sin_family = AF_INET;
    si_me.sin_port = htons(53);
    si_me.sin_addr.s_addr = INADDR_ANY;

    if (bind(sock, (struct sockaddr*)&si_me, sizeof(si_me)) < 0) {
        int err = errno;
        ESP_LOGE(TAG, "dns_task: bind() failed: %d (%s)", err, strerror(err));
        close(sock);
        vTaskDelete(NULL);
        return;
    }

    // log indirizzo effettivamente bindato
    struct sockaddr_in sa;
    socklen_t sa_len = sizeof(sa);
    if (getsockname(sock, (struct sockaddr*)&sa, &sa_len) == 0) {
        char a[16];
        inet_ntop(AF_INET, &sa.sin_addr, a, sizeof(a));
        ESP_LOGI(TAG, "dns_task: bound addr=%s port=%d", a, ntohs(sa.sin_port));
    } else {
        ESP_LOGW(TAG, "dns_task: getsockname failed");
    }

    ESP_LOGI(TAG, "dns_task: bind() OK on port 53, waiting for queries");

    while (1) {
        int len = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&si_other, &slen);
        if (len < 0) {
            int err = errno;
            ESP_LOGW(TAG, "dns_task: recvfrom error %d (%s)", err, strerror(err));
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (len < 12) {
            ESP_LOGW(TAG, "dns_task: short packet %d", len);
            continue;
        }

        char cli_ip[16];
        inet_ntop(AF_INET, &si_other.sin_addr, cli_ip, sizeof(cli_ip));
        ESP_LOGI(TAG, "dns_task: recvfrom %d bytes from %s:%d", len, cli_ip, ntohs(si_other.sin_port));

        // hexdump (prima 128 byte)
        {
            char hexbuf[512];
            int pos = 0;
            for (int i = 0; i < len && i < 128 && pos + 3 < (int)sizeof(hexbuf); ++i) {
                pos += snprintf(&hexbuf[pos], sizeof(hexbuf)-pos, "%02X ", buf[i]);
            }
            ESP_LOGI(TAG, "dns_task: packet hex: %s", hexbuf);
        }

        // parsing robust del QNAME
        int idx = 12;
        bool malformed = false;
        char qname[256];
        int qpos = 0;
        while (idx < len) {
            uint8_t lablen = buf[idx];
            if (lablen == 0) { // termine qname
                idx++;
                break;
            }
            // controllo limiti
            if (lablen > 63 || idx + 1 + lablen > len) {
                malformed = true;
                break;
            }
            if (qpos != 0 && qpos + 1 < (int)sizeof(qname)) qname[qpos++] = '.';
            if (qpos + lablen < (int)sizeof(qname)) {
                memcpy(&qname[qpos], &buf[idx+1], lablen);
                qpos += lablen;
                qname[qpos] = '\0';
            } else {
                malformed = true;
                break;
            }
            idx += 1 + lablen;
        }

        if (malformed) {
            ESP_LOGW(TAG, "dns_task: malformed query while parsing qname, idx=%d len=%d", idx, len);
            continue;
        }
        if (idx + 4 > len) {
            ESP_LOGW(TAG, "dns_task: not enough bytes for QTYPE/QCLASS, idx=%d len=%d", idx, len);
            continue;
        }

        ESP_LOGI(TAG, "dns_task: question name='%s'", qname[0] ? qname : "(root)");

        // qtype/qclass (opzionale uso)
        uint16_t qtype = (buf[idx] << 8) | buf[idx+1];
        uint16_t qclass = (buf[idx+2] << 8) | buf[idx+3];
        ESP_LOGI(TAG, "dns_task: QTYPE=%u QCLASS=%u", qtype, qclass);

        /* fine della sezione domanda: idx punta all'inizio di QTYPE, quindi qend = idx+4 */
        int qend = idx + 4;

        // continua con costruzione e invio della risposta come prima...

        uint8_t resp[512];
        memset(resp,0,sizeof(resp));
        // copia id e imposta flags (standard response)
        resp[0]=buf[0]; resp[1]=buf[1];
        resp[2]=0x81; resp[3]=0x80;
        resp[4]=0x00; resp[5]=0x01; // qdcount 1
        resp[6]=0x00; resp[7]=0x01; // ancount 1

        // copia domanda
        int qlen = qend - 12;
        memcpy(&resp[12], &buf[12], qlen);
        int off = 12 + qlen;

        // answer: pointer to name (0xC00C)
        resp[off++] = 0xC0; resp[off++] = 0x0C;
        resp[off++] = 0x00; resp[off++] = 0x01; // TYPE A
        resp[off++] = 0x00; resp[off++] = 0x01; // CLASS IN
        resp[off++] = 0x00; resp[off++] = 0x00; resp[off++] = 0x01; resp[off++] = 0x2C; // TTL 300
        resp[off++] = 0x00; resp[off++] = 0x04; // rdlength 4

        // rdata = IP (my_ap_ip è in network order)
        memcpy(&resp[off], &my_ap_ip, 4);
        off += 4;

        int sent = sendto(sock, resp, off, 0, (struct sockaddr*)&si_other, slen);
        if (sent < 0) {
            int err = errno;
            ESP_LOGW(TAG, "dns_task: sendto failed %d (%s)", err, strerror(err));
        } else {
            ESP_LOGI(TAG, "dns_task: sent %d bytes to %s", sent, cli_ip);
        }
    }

    close(sock);
    vTaskDelete(NULL);
}

/* funzione pubblica: avvia solo il DNS responder (non più l'httpd) */
void wifi_captive_portal_esp_idf(void)
{
    char ipbuf[32];
    ip4_to_str(my_ap_ip, ipbuf, sizeof(ipbuf));
    ESP_LOGI(TAG, "Starting captive portal DNS task, AP IP=%s", ipbuf);

    TaskHandle_t th = NULL;
    BaseType_t r = xTaskCreate(dns_task, "cp_dns", 8*1024, NULL, 5, &th);
    if (r != pdPASS) {
        ESP_LOGE(TAG, "xTaskCreate(dns_task) failed: %d", r);
    } else {
        ESP_LOGI(TAG, "dns_task created, handle=%p", (void*)th);
    }
}