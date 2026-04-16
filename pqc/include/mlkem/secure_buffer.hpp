#pragma once

// Auto-zeroing heap buffer for sensitive cryptographic material.

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <stdexcept>

namespace mlkem {

inline void secure_zero(void *ptr, size_t len) noexcept {
#if defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__)
    explicit_bzero(ptr, len);
#elif defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
    // Fallback: write through a volatile pointer so the compiler cannot
    // prove the memory is dead and elide the store.
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; ++i) p[i] = 0;
#endif
}

template<size_t N>
class SecureBuffer {
public:
    SecureBuffer() : data_(new uint8_t[N]{}) {}

    ~SecureBuffer() {
        zeroize();
        delete[] data_;
    }

    // Non-copyable — never duplicate secret material implicitly.
    SecureBuffer(const SecureBuffer &)            = delete;
    SecureBuffer &operator=(const SecureBuffer &) = delete;

    // Move: transfer ownership, leave the source in a safe (null) state.
    SecureBuffer(SecureBuffer &&other) noexcept : data_(other.data_) {
        other.data_ = nullptr;
    }
    SecureBuffer &operator=(SecureBuffer &&other) noexcept {
        if (this != &other) {
            zeroize();
            delete[] data_;
            data_ = other.data_;
            other.data_ = nullptr;
        }
        return *this;
    }

    // Explicit wipe — can be called before destruction if desired.
    void zeroize() noexcept {
        if (data_) secure_zero(data_, N);
    }

    [[nodiscard]] uint8_t       *data()       noexcept { return data_; }
    [[nodiscard]] const uint8_t *data() const noexcept { return data_; }
    [[nodiscard]] static constexpr size_t size() noexcept { return N; }

    uint8_t       &operator[](size_t i)       { return data_[i]; }
    const uint8_t &operator[](size_t i) const { return data_[i]; }

private:
    uint8_t *data_;
};

} // namespace mlkem
