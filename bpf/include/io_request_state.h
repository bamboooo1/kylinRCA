#ifndef KYLINRCA_IO_REQUEST_STATE_H
#define KYLINRCA_IO_REQUEST_STATE_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* 探针用这份状态跟踪单个块请求，生命周期测试直接复用同一套状态更新逻辑。 */
struct io_request_start {
    __u64 start_ns;
    __u64 bytes;
    __u64 sector;
    __u32 major;
    __u32 minor;
    __u32 operation;
    __u32 status;
    __u64 requeue_count; //重排次数
    __u32 awaiting_reissue; //重排等待下发的标志
};

/* 重排探针调用此函数为再次下发登记标记，累计重排次数在达到上限后保持饱和。 */
static __inline __attribute__((always_inline)) void
io_state_requeue(struct io_request_start *s)
{
    if (s->requeue_count != ~(__u64)0) ++s->requeue_count;
    s->awaiting_reissue = 1;
}

/* 再次下发时清除等待标记，返回此前是否观察到重排，同时保留首次下发的记录。 */
static __inline __attribute__((always_inline)) int
io_state_reissue(struct io_request_start *s)
{
    int expected = s->awaiting_reissue != 0;
    s->awaiting_reissue = 0;
    return expected;
}

/* 完成探针提交当次状态和字节数，保留首次错误，并判断是否可结算整个请求。 */
static __inline __attribute__((always_inline)) int
io_state_complete(struct io_request_start *s, __u32 status,
                  __u32 completed, __u32 remaining, int has_bio)
{
    if (status && !s->status) s->status = status;
    return !has_bio || completed >= remaining;
}
#endif
