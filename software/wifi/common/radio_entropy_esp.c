/*
 * radio_entropy_esp.c
 *
 * The chip side of radio_entropy.c, for the ESP32-S3 (software/u64ctrl).
 */

#include <stdarg.h>
#include <stdio.h>
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "bootloader_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "soc/soc.h"
#include "esp_private/periph_ctrl.h"
#if CONFIG_IDF_TARGET_ESP32S3
#include "soc/apb_saradc_reg.h"
#include "soc/system_reg.h"
#include "soc/sens_reg.h"
#else
#error "radio_entropy: no readback for this chip"
#endif
#include "radio_entropy.h"
#include "radio_entropy_port.h"

_Static_assert(RE_ERR_BUSY == ESP_ERR_TIMEOUT, "RE_ERR_BUSY is an esp_err_t");
_Static_assert(RE_ERR_RECURSION == ESP_ERR_INVALID_STATE, "RE_ERR_RECURSION is an esp_err_t");
_Static_assert(RE_ESP_ERR_INVALID_ARG == ESP_ERR_INVALID_ARG, "an esp_err_t");
_Static_assert(RE_ESP_ERR_INVALID_STATE == ESP_ERR_INVALID_STATE, "an esp_err_t");

// On ESP-IDF 5 the S3's bootloader_random_disable() leaves the SAR ADC's digital block in
// reset, so that every later enable fails its readback (measured on the S3 with 5.3.1),
// and it writes the SAR power force behind the reference count that the PHY and the ADC
// driver share. ESP-IDF 6 does neither, and the module is built with it.
#if ESP_IDF_VERSION < ESP_IDF_VERSION_VAL(6, 0, 0)
#error "radio_entropy: the ESP32-S3 needs ESP-IDF 6 for the SAR ADC source"
#endif

static const char *TAG = "radio_entropy";

static portMUX_TYPE lock_mux = portMUX_INITIALIZER_UNLOCKED;

void re_port_lock(void)
{
    portENTER_CRITICAL(&lock_mux);
}

void re_port_unlock(void)
{
    portEXIT_CRITICAL(&lock_mux);
}

uint32_t re_port_now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

void re_port_delay_ms(uint32_t ms)
{
    TickType_t ticks = pdMS_TO_TICKS(ms);
    vTaskDelay(ticks ? ticks : 1);
}

uintptr_t re_port_task(void)
{
    return (uintptr_t)xTaskGetCurrentTaskHandle();
}

void re_port_random_enable(void)
{
    bootloader_random_enable();
}

void re_port_random_disable(void)
{
    bootloader_random_disable();
}

void re_port_adc_ready(void)
{
    // The same register and lock as the ADC driver's own claim (adc_apb_periph_claim())
    PERIPH_RCC_ATOMIC() {
        SET_PERI_REG_MASK(SYSTEM_PERIP_CLK_EN0_REG, SYSTEM_APB_SARADC_CLK_EN);
    }
}

// The registers that bootloader_random_enable() sets
bool re_port_random_readback(void)
{
    return ((REG_READ(APB_SARADC_CTRL2_REG) & APB_SARADC_TIMER_EN) != 0) &&
           ((REG_READ(SENS_SAR_MEAS1_MUX_REG) & SENS_SAR1_DIG_FORCE) != 0);
}

void re_port_log(const char *fmt, ...)
{
    char line[96];
    va_list args;
    va_start(args, fmt);
    vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);
    ESP_LOGW(TAG, "%s", line);
}
