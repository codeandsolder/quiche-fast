// Copyright (C) 2026, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use octets::Octets;
use octets::OctetsMut;

#[test]
fn get_u() -> octets::Result<()> {
    let d = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    ];

    let mut b = Octets::with_slice(&d);
    assert_eq!(b.cap(), 18);
    assert_eq!(b.off(), 0);

    assert_eq!(b.get_u8()?, 1);
    assert_eq!(b.cap(), 17);
    assert_eq!(b.off(), 1);

    assert_eq!(b.get_u16()?, 0x203);
    assert_eq!(b.cap(), 15);
    assert_eq!(b.off(), 3);

    assert_eq!(b.get_u24()?, 0x40506);
    assert_eq!(b.cap(), 12);
    assert_eq!(b.off(), 6);

    assert_eq!(b.get_u32()?, 0x0708_090a);
    assert_eq!(b.cap(), 8);
    assert_eq!(b.off(), 10);

    assert_eq!(b.get_u64()?, 0x0b0c_0d0e_0f10_1112);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 18);

    assert!(b.get_u8().is_err());
    assert!(b.get_u16().is_err());
    assert!(b.get_u24().is_err());
    assert!(b.get_u32().is_err());
    assert!(b.get_u64().is_err());

    Ok(())
}

#[test]
fn get_u_mut() -> octets::Result<()> {
    let mut d = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    ];

    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.cap(), 18);
    assert_eq!(b.off(), 0);

    assert_eq!(b.get_u8()?, 1);
    assert_eq!(b.cap(), 17);
    assert_eq!(b.off(), 1);

    assert_eq!(b.get_u16()?, 0x203);
    assert_eq!(b.cap(), 15);
    assert_eq!(b.off(), 3);

    assert_eq!(b.get_u24()?, 0x40506);
    assert_eq!(b.cap(), 12);
    assert_eq!(b.off(), 6);

    assert_eq!(b.get_u32()?, 0x0708_090a);
    assert_eq!(b.cap(), 8);
    assert_eq!(b.off(), 10);

    assert_eq!(b.get_u64()?, 0x0b0c_0d0e_0f10_1112);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 18);

    assert!(b.get_u8().is_err());
    assert!(b.get_u16().is_err());
    assert!(b.get_u24().is_err());
    assert!(b.get_u32().is_err());
    assert!(b.get_u64().is_err());

    Ok(())
}

#[test]
fn peek_u() -> octets::Result<()> {
    let d = [1, 2];

    let mut b = Octets::with_slice(&d);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_u8()?, 1);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_u8()?, 1);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    b.get_u16()?;

    assert!(b.peek_u8().is_err());

    Ok(())
}

#[test]
fn peek_u_mut() -> octets::Result<()> {
    let mut d = [1, 2];

    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_u8()?, 1);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_u8()?, 1);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 0);

    b.get_u16()?;

    assert!(b.peek_u8().is_err());

    Ok(())
}

#[test]
fn get_bytes() -> octets::Result<()> {
    let d = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.get_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 5);
    assert_eq!(b.off(), 5);

    assert_eq!(b.get_bytes(3)?.as_ref(), [6, 7, 8]);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 8);

    assert!(b.get_bytes(3).is_err());
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 8);

    assert_eq!(b.get_bytes(2)?.as_ref(), [9, 10]);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 10);

    assert!(b.get_bytes(2).is_err());

    Ok(())
}

#[test]
fn get_bytes_mut() -> octets::Result<()> {
    let mut d = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.get_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 5);
    assert_eq!(b.off(), 5);

    assert_eq!(b.get_bytes(3)?.as_ref(), [6, 7, 8]);
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 8);

    assert!(b.get_bytes(3).is_err());
    assert_eq!(b.cap(), 2);
    assert_eq!(b.off(), 8);

    assert_eq!(b.get_bytes(2)?.as_ref(), [9, 10]);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 10);

    assert!(b.get_bytes(2).is_err());

    Ok(())
}

#[test]
fn length_prefixed_subcursors() -> octets::Result<()> {
    // All three prefix encodings, a valid body, then a prefix with a
    // truncated body. Both cursor types must consume the prefix only.
    let bytes = [2, 1, 2, 0, 1, 3, 0x40, 2, 4, 5, 3, 6];
    let mut immutable = Octets::with_slice(&bytes);
    let mut writable = bytes;
    let mut mutable = OctetsMut::with_slice(&mut writable);

    assert_eq!(immutable.get_bytes_with_u8_length()?.as_ref(), [1, 2]);
    assert_eq!(mutable.get_bytes_with_u8_length()?.as_ref(), [1, 2]);
    assert_eq!(immutable.get_bytes_with_u16_length()?.as_ref(), [3]);
    assert_eq!(mutable.get_bytes_with_u16_length()?.as_ref(), [3]);
    assert_eq!(immutable.get_bytes_with_varint_length()?.as_ref(), [4, 5]);
    assert_eq!(mutable.get_bytes_with_varint_length()?.as_ref(), [4, 5]);
    assert!(immutable.get_bytes_with_u8_length().is_err());
    assert!(mutable.get_bytes_with_u8_length().is_err());
    assert_eq!(immutable.off(), 11);
    assert_eq!(mutable.off(), 11);
    assert_eq!(immutable.peek_bytes(1)?.as_ref(), [6]);
    assert_eq!(mutable.peek_bytes(1)?.as_ref(), [6]);
    assert_eq!(immutable.get_bytes(1)?.as_ref(), [6]);
    assert_eq!(mutable.get_bytes(1)?.as_ref(), [6]);
    assert_eq!(immutable.cap(), 0);
    assert_eq!(mutable.cap(), 0);
    Ok(())
}

#[test]
fn peek_bytes() -> octets::Result<()> {
    let d = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    b.get_bytes(5)?;

    Ok(())
}

#[test]
fn peek_bytes_mut() -> octets::Result<()> {
    let mut d = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    assert_eq!(b.peek_bytes(5)?.as_ref(), [1, 2, 3, 4, 5]);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);

    b.get_bytes(5)?;

    Ok(())
}

#[test]
fn get_varint() -> octets::Result<()> {
    let d = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 151_288_809_941_952_652);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 8);

    let d = [0x9d, 0x7f, 0x3e, 0x7d];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 494_878_333);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 4);

    let d = [0x7b, 0xbd];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 15293);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 2);

    let d = [0x40, 0x25];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 37);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 2);

    let d = [0x25];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 37);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 1);

    Ok(())
}

#[test]
fn get_varint_mut() -> octets::Result<()> {
    let mut d = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 151_288_809_941_952_652);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 8);

    let mut d = [0x9d, 0x7f, 0x3e, 0x7d];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 494_878_333);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 4);

    let mut d = [0x7b, 0xbd];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 15293);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 2);

    let mut d = [0x40, 0x25];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 37);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 2);

    let mut d = [0x25];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 37);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 1);

    Ok(())
}

#[test]
fn put_varint() {
    let mut d = [0; 8];
    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.put_varint(151_288_809_941_952_652).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 8);
    }
    let exp = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
    assert_eq!(&d, &exp);

    let mut d = [0; 4];
    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.put_varint(494_878_333).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 4);
    }
    let exp = [0x9d, 0x7f, 0x3e, 0x7d];
    assert_eq!(&d, &exp);

    let mut d = [0; 2];
    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.put_varint(15293).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 2);
    }
    let exp = [0x7b, 0xbd];
    assert_eq!(&d, &exp);

    let mut d = [0; 1];
    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.put_varint(37).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 1);
    }
    let exp = [0x25];
    assert_eq!(&d, &exp);

    let mut d = [0; 3];
    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.put_varint(151_288_809_941_952_652).is_err());
        assert_eq!(b.cap(), 3);
        assert_eq!(b.off(), 0);
    }
    let exp = [0; 3];
    assert_eq!(&d, &exp);
}

#[test]
fn varint_too_large() {
    let mut d = [0; 3];
    let mut b = OctetsMut::with_slice(&mut d);
    assert!(b.put_varint(u64::MAX).is_err());
}

#[test]
fn encoded_varint_width_boundaries() {
    for width in 0..=10 {
        for value in [
            0,
            1,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            octets::MAX_VAR_INT,
            octets::MAX_VAR_INT + 1,
            u64::MAX,
        ] {
            let expected = matches!(width, 1 | 2 | 4 | 8) &&
                value <= octets::MAX_VAR_INT &&
                octets::varint_len(value) <= width;
            let encoded = octets::EncodedVarint::with_len(value, width);
            assert_eq!(encoded.is_ok(), expected);

            let mut storage = [0xa5; 9];
            let mut writer = OctetsMut::with_slice(&mut storage);
            let actual = writer.put_varint_with_len(value, width);
            assert_eq!(actual.is_ok(), expected);

            if let Ok(encoded) = encoded {
                let bytes = encoded.as_ref();
                assert_eq!(bytes.len(), width);
                assert_eq!(actual.as_deref(), Ok(bytes));
                assert_eq!(writer.off(), width);
                let mut reader = Octets::with_slice(bytes);
                assert_eq!(reader.get_varint(), Ok(value));
                assert_eq!(reader.cap(), 0);
                assert_eq!(octets::varint_parse_len(bytes[0]), width);
                assert_eq!(&storage[width..], &[0xa5; 9][width..]);
            } else {
                assert_eq!(writer.off(), 0);
                assert_eq!(storage, [0xa5; 9]);
            }
        }
    }
}

#[test]
fn put_varint_with_len_rejects_invalid_values() {
    let mut storage = [0_u8; 8];
    let mut b = OctetsMut::with_slice(&mut storage);

    assert!(b.put_varint_with_len(64, 1).is_err());
    assert!(b.put_varint_with_len(16_384, 2).is_err());
    assert!(b.put_varint_with_len(1 << 30, 4).is_err());
    assert!(b.put_varint_with_len(octets::MAX_VAR_INT + 1, 8).is_err());
    assert!(b.put_varint_with_len(0, 0).is_err());
    assert!(b.put_varint_with_len(0, 3).is_err());
    assert_eq!(b.off(), 0);
}

#[test]
fn put_u() {
    let mut d = [0; 18];

    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert_eq!(b.cap(), 18);
        assert_eq!(b.off(), 0);

        assert!(b.put_u8(1).is_ok());
        assert_eq!(b.cap(), 17);
        assert_eq!(b.off(), 1);

        assert!(b.put_u16(0x203).is_ok());
        assert_eq!(b.cap(), 15);
        assert_eq!(b.off(), 3);

        assert!(b.put_u24(0x40506).is_ok());
        assert_eq!(b.cap(), 12);
        assert_eq!(b.off(), 6);

        assert!(b.put_u32(0x0708_090a).is_ok());
        assert_eq!(b.cap(), 8);
        assert_eq!(b.off(), 10);

        assert!(b.put_u64(0x0b0c_0d0e_0f10_1112).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 18);

        assert!(b.put_u8(1).is_err());
    }

    let exp = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    ];
    assert_eq!(&d, &exp);
}

#[test]
fn put_bytes() {
    let mut d = [0; 5];

    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert_eq!(b.cap(), 5);
        assert_eq!(b.off(), 0);

        let p = [0x0a, 0x0b, 0x0c, 0x0d, 0x0e];
        assert!(b.put_bytes(&p).is_ok());
        assert_eq!(b.cap(), 0);
        assert_eq!(b.off(), 5);

        assert!(b.put_u8(1).is_err());
    }

    let exp = [0xa, 0xb, 0xc, 0xd, 0xe];
    assert_eq!(&d, &exp);
}

#[test]
fn rewind() -> octets::Result<()> {
    let d = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
    let mut b = Octets::with_slice(&d);
    assert_eq!(b.get_varint()?, 151_288_809_941_952_652);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 8);

    assert_eq!(b.rewind(4), Ok(()));
    assert_eq!(b.cap(), 4);
    assert_eq!(b.off(), 4);

    assert_eq!(b.get_u8()?, 0xff);
    assert_eq!(b.cap(), 3);
    assert_eq!(b.off(), 5);

    assert!(b.rewind(6).is_err());

    assert_eq!(b.rewind(5), Ok(()));
    assert_eq!(b.cap(), 8);
    assert_eq!(b.off(), 0);

    assert!(b.rewind(1).is_err());

    Ok(())
}

#[test]
fn rewind_mut() -> octets::Result<()> {
    let mut d = [0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c];
    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.get_varint()?, 151_288_809_941_952_652);
    assert_eq!(b.cap(), 0);
    assert_eq!(b.off(), 8);

    assert_eq!(b.rewind(4), Ok(()));
    assert_eq!(b.cap(), 4);
    assert_eq!(b.off(), 4);

    assert_eq!(b.get_u8()?, 0xff);
    assert_eq!(b.cap(), 3);
    assert_eq!(b.off(), 5);

    assert!(b.rewind(6).is_err());

    assert_eq!(b.rewind(5), Ok(()));
    assert_eq!(b.cap(), 8);
    assert_eq!(b.off(), 0);

    assert!(b.rewind(1).is_err());

    Ok(())
}

#[test]
fn split() -> octets::Result<()> {
    let mut d = b"helloworld".to_vec();

    let mut b = OctetsMut::with_slice(&mut d);
    assert_eq!(b.cap(), 10);
    assert_eq!(b.off(), 0);
    assert_eq!(b.as_ref(), b"helloworld");

    assert!(b.get_bytes(5).is_ok());
    assert_eq!(b.cap(), 5);
    assert_eq!(b.off(), 5);
    assert_eq!(b.as_ref(), b"world");

    let off = b.off();

    let (first, last) = b.split_at(off)?;
    assert_eq!(first.cap(), 5);
    assert_eq!(first.off(), 0);
    assert_eq!(first.as_ref(), b"hello");

    assert_eq!(last.cap(), 5);
    assert_eq!(last.off(), 0);
    assert_eq!(last.as_ref(), b"world");

    Ok(())
}

#[test]
fn split_at() -> octets::Result<()> {
    let mut d = b"helloworld".to_vec();

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let (first, second) = b.split_at(5)?;

        let mut exp1 = b"hello".to_vec();
        assert_eq!(first.as_ref(), &mut exp1[..]);

        let mut exp2 = b"world".to_vec();
        assert_eq!(second.as_ref(), &mut exp2[..]);
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let (first, second) = b.split_at(10)?;

        let mut exp1 = b"helloworld".to_vec();
        assert_eq!(first.as_ref(), &mut exp1[..]);

        let mut exp2 = b"".to_vec();
        assert_eq!(second.as_ref(), &mut exp2[..]);
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let (first, second) = b.split_at(9)?;

        let mut exp1 = b"helloworl".to_vec();
        assert_eq!(first.as_ref(), &mut exp1[..]);

        let mut exp2 = b"d".to_vec();
        assert_eq!(second.as_ref(), &mut exp2[..]);
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.split_at(11).is_err());
    }

    Ok(())
}

#[test]
fn slice() -> octets::Result<()> {
    let d = b"helloworld".to_vec();

    {
        let b = Octets::with_slice(&d);
        let exp = b"hello".to_vec();
        assert_eq!(b.slice(5), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        let exp = b"".to_vec();
        assert_eq!(b.slice(0), Ok(&exp[..]));
    }

    {
        let mut b = Octets::with_slice(&d);
        b.get_bytes(5)?;

        let exp = b"world".to_vec();
        assert_eq!(b.slice(5), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        assert!(b.slice(11).is_err());
    }

    Ok(())
}

#[test]
fn slice_mut() -> octets::Result<()> {
    let mut d = b"helloworld".to_vec();

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"hello".to_vec();
        assert_eq!(b.slice(5), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"".to_vec();
        assert_eq!(b.slice(0), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        b.get_bytes(5)?;

        let mut exp = b"world".to_vec();
        assert_eq!(b.slice(5), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.slice(11).is_err());
    }

    Ok(())
}

#[test]
fn slice_last() -> octets::Result<()> {
    let d = b"helloworld".to_vec();

    {
        let b = Octets::with_slice(&d);
        let exp = b"orld".to_vec();
        assert_eq!(b.slice_last(4), Ok(&exp[..]));
    }

    {
        let mut b = Octets::with_slice(&d);
        b.get_bytes(5)?;
        let exp = b"orld".to_vec();
        assert_eq!(b.slice_last(4), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        let exp = b"d".to_vec();
        assert_eq!(b.slice_last(1), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        let exp = b"".to_vec();
        assert_eq!(b.slice_last(0), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        let exp = b"helloworld".to_vec();
        assert_eq!(b.slice_last(10), Ok(&exp[..]));
    }

    {
        let b = Octets::with_slice(&d);
        assert!(b.slice_last(11).is_err());
    }

    Ok(())
}

#[test]
fn slice_last_mut() -> octets::Result<()> {
    let mut d = b"helloworld".to_vec();

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"orld".to_vec();
        assert_eq!(b.slice_last(4), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        b.get_bytes(5)?;
        let mut exp = b"orld".to_vec();
        assert_eq!(b.slice_last(4), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"d".to_vec();
        assert_eq!(b.slice_last(1), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"".to_vec();
        assert_eq!(b.slice_last(0), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        let mut exp = b"helloworld".to_vec();
        assert_eq!(b.slice_last(10), Ok(&mut exp[..]));
    }

    {
        let mut b = OctetsMut::with_slice(&mut d);
        assert!(b.slice_last(11).is_err());
    }

    Ok(())
}
