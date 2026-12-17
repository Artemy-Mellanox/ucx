/**
 * Copyright (c) NVIDIA CORPORATION & AFFILIATES, 2025-2026. ALL RIGHTS RESERVED.
 *
 * See file LICENSE for terms.
 */

#ifndef UCP_DEVICE_TYPES_H
#define UCP_DEVICE_TYPES_H

#include <uct/api/device/uct_device_types.h>
#include <uct/api/uct_def.h>
#include <uct/api/uct.h>


#define UCP_DEVICE_MEM_LIST_VERSION_V1 3


/* Number of channels a device endpoint describes, a power of two */
#define UCP_DEVICE_EP_NUM_CHANNELS 64

/* An entry of a device endpoint holds the lane of its channel, with this bit
 * set while the channel moves to another lane */
#define UCP_DEVICE_EP_ENTRY_DRAINING 0x100u


/**
 * @ingroup UCP_DEVICE
 * @brief Channel to lane mapping of a remote endpoint, stored on GPU memory.
 *
 * The channel id of a transfer selects an entry of the table. The entries are
 * written by GPU code only, the requests by the host only.
 *
 * A request which differs from the lane of its entry asks to move the channel
 * to that lane. The first GPU thread which sees the request flushes the channel
 * on the old lane before the channel is used on the new one.
 */
typedef struct ucp_device_ep {
    /** Lane of each channel, with the move flag set while it moves */
    uint64_t entry[UCP_DEVICE_EP_NUM_CHANNELS];

    /** Lane each channel should use */
    uint64_t req[UCP_DEVICE_EP_NUM_CHANNELS];
} ucp_device_ep_t;


/**
 * @ingroup UCP_DEVICE
 * @brief Descriptor list handle for remote memory stored on GPU memory.
 *
 * This handle is obtained and managed with functions called on host. It can be
 * used repeatedly from GPU code to perform memory transfers.
 *
 * The handle and most of its content is stored on GPU memory, with the intent
 * to be as memory-local as possible.
 */
typedef struct ucp_device_remote_mem_list {
    /**
     * Structure version. Allow runtime ABI compatibility checks between host
     * and device code.
     */
    uint16_t                     version;

    /**
     * Number of lanes in each memory descriptor.
     */
    uint16_t                     num_lanes;

    /**
     * Number of entries in the memory descriptors array @a elems.
     */
    uint32_t                     length;

    /**
     * UCT memory element objects are allocated contiguously. They are
     * followed by an array of @a length pointers to the device endpoint of
     * each element, which is NULL if the channel id selects the lane.
     */
    uct_device_remote_mem_elem_t mem_elements[0];
} ucp_device_remote_mem_list_t;


/**
 * @ingroup UCP_DEVICE
 * @brief Descriptor list handle for local memory stored on GPU memory.
 *
 * This handle is obtained and managed with functions called on host. It can be
 * used repeatedly from GPU code to perform memory transfers.
 *
 * The handle and most of its content is stored on GPU memory, with the intent
 * to be as memory-local as possible.
 */
typedef struct ucp_device_local_mem_list {
    /**
     * Structure version. Allow runtime ABI compatibility checks between host
     * and device code.
     */
    uint16_t                    version;

    /**
     * Number of lanes in each memory descriptor.
     */
    uint16_t                    num_lanes;

    /**
     * Number of entries in the memory descriptors array @a elems.
     */
    uint32_t                    length;

    uct_device_local_mem_elem_t mem_elements[0];
} ucp_device_local_mem_list_t;

#endif /* UCP_DEVICE_TYPES_H */
