/*
	Copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2010 PeerBlock, LLC

	This software is provided 'as-is', without any express or implied
	warranty.  In no event will the authors be held liable for any damages
	arising from the use of this software.

	Permission is granted to anyone to use this software for any purpose,
	including commercial applications, and to alter it and redistribute it
	freely, subject to the following restrictions:

	1. The origin of this software must not be misrepresented; you must not
		claim that you wrote the original software. If you use this software
		in a product, an acknowledgment in the product documentation would be
		appreciated but is not required.
	2. Altered source versions must be plainly marked as such, and must not be
		misrepresented as being the original software.
	3. This notice may not be removed or altered from any source distribution.

*/

#ifndef __UTF8_H__
#define __UTF8_H__

#include <string>
#include <iterator>
#include <stdexcept>

class utf8_error : public std::runtime_error {
public:
	utf8_error(const char *msg) : runtime_error(msg) {}
};

template<typename InputIterator, typename OutputIterator>
static OutputIterator utf8_wchar(InputIterator first, InputIterator last, OutputIterator dest) {
    while (first != last) {
        unsigned int lead = static_cast<unsigned char>(*first++), value;
        unsigned int remaining, minimum;
        if (lead < 0x80) { *dest++ = static_cast<wchar_t>(lead); continue; }
        if (lead >= 0xc2 && lead <= 0xdf) { value = lead & 31; remaining = 1; minimum = 0x80; }
        else if (lead >= 0xe0 && lead <= 0xef) { value = lead & 15; remaining = 2; minimum = 0x800; }
        else if (lead >= 0xf0 && lead <= 0xf4) { value = lead & 7; remaining = 3; minimum = 0x10000; }
        else throw utf8_error("invalid UTF-8 lead byte");
        while (remaining--) {
            if (first == last) throw utf8_error("incomplete UTF-8 label");
            unsigned int next = static_cast<unsigned char>(*first++);
            if ((next & 0xc0) != 0x80) throw utf8_error("invalid UTF-8 continuation");
            value = (value << 6) | (next & 63);
        }
        if (value < minimum || (value >= 0xd800 && value <= 0xdfff) || value > 0x10ffff)
            throw utf8_error("invalid Unicode scalar");
        if (sizeof(wchar_t) == 2 && value > 0xffff) {
            value -= 0x10000;
            *dest++ = static_cast<wchar_t>(0xd800 + (value >> 10));
            value = 0xdc00 + (value & 1023);
        }
        *dest++ = static_cast<wchar_t>(value);
    }
    return dest;
}

template<typename InputIterator, typename OutputIterator>
static OutputIterator wchar_utf8(InputIterator first, InputIterator last, OutputIterator dest) {
    while (first != last) {
        unsigned int value = static_cast<unsigned int>(*first++);
        if (sizeof(wchar_t) == 2 && value >= 0xd800 && value <= 0xdbff) {
            if (first == last || *first < 0xdc00 || *first > 0xdfff)
                throw utf8_error("incomplete UTF-16 label");
            value = 0x10000 + ((value - 0xd800) << 10) + (*first++ - 0xdc00);
        }
        if ((value >= 0xd800 && value <= 0xdfff) || value > 0x10ffff)
            throw utf8_error("invalid Unicode scalar");
        if (value < 0x80) { *dest++ = static_cast<char>(value); continue; }
        if (value < 0x800) {
            *dest++ = static_cast<char>(0xc0 | (value >> 6));
        } else {
            if (value < 0x10000) {
                *dest++ = static_cast<char>(0xe0 | (value >> 12));
            } else {
                *dest++ = static_cast<char>(0xf0 | (value >> 18));
                *dest++ = static_cast<char>(0x80 | ((value >> 12) & 63));
            }
            *dest++ = static_cast<char>(0x80 | ((value >> 6) & 63));
        }
        *dest++ = static_cast<char>(0x80 | (value & 63));
    }
    return dest;
}

static void utf8_wchar(const std::string &utf8, std::wstring &wchar) {
	wchar.clear();
	utf8_wchar(utf8.begin(), utf8.end(), std::back_inserter(wchar));
}

static std::wstring utf8_wchar(const std::string &str) {
	std::wstring ret;
	utf8_wchar(str, ret);
	return ret;
}

static void wchar_utf8(const std::wstring &wchar, std::string &utf8) {
	utf8.clear();
	wchar_utf8(wchar.begin(), wchar.end(), std::back_inserter(utf8));
}

static std::string wchar_utf8(const std::wstring &str) {
	std::string ret;
	wchar_utf8(str, ret);
	return ret;
}

#endif
