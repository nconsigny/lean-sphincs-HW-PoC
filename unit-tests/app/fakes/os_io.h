#pragma once

// Stand-in for the SDK's io/include/os_io.h in the unit tests: the receive and transmit buffers and the packet
// types (the SDK's values).

#define OS_IO_BUFFER_SIZE 272

typedef enum {
    OS_IO_PACKET_TYPE_NONE = 0x00,
    OS_IO_PACKET_TYPE_SEPH = 0x01,
    OS_IO_PACKET_TYPE_SE_EVT = 0x02,
    OS_IO_PACKET_TYPE_RAW_APDU = 0x10,
    OS_IO_PACKET_TYPE_USB_HID_APDU = 0x20,
    OS_IO_PACKET_TYPE_USB_WEBUSB_APDU = 0x21,
    OS_IO_PACKET_TYPE_USB_CCID_APDU = 0x22,
    OS_IO_PACKET_TYPE_USB_U2F_HID_APDU = 0x23,
    OS_IO_PACKET_TYPE_USB_U2F_HID_CBOR = 0x24,
    OS_IO_PACKET_TYPE_USB_U2F_HID_CANCEL = 0x25,
    OS_IO_PACKET_TYPE_USB_U2F_HID_RAW = 0x26,
    OS_IO_PACKET_TYPE_USB_CDC_RAW = 0x29,
    OS_IO_PACKET_TYPE_BLE_APDU = 0x30,
    OS_IO_PACKET_TYPE_NFC_APDU = 0x40,
    OS_IO_PACKET_TYPE_AT_CMD = 0x42,
} os_io_packet_type_t;

extern unsigned char G_io_rx_buffer[OS_IO_BUFFER_SIZE + 1];
extern unsigned char G_io_tx_buffer[OS_IO_BUFFER_SIZE + 1];
#define G_io_apdu_buffer G_io_tx_buffer
