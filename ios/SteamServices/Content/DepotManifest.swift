// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright 2026 Jfishin, 125hz
// Madeira Converter Exception: see LICENSE-EXCEPTION.md
//
// Derived from Jfishin's Madeira Steam client, used in Madeira with the
// author's permission (see docs/STEAM_SIGNIN.md, "Provenance"). Adapted for
// the owned library and downloads (docs/STEAM_LIBRARY.md).

import Foundation

/// A parsed Steam depot manifest: the files of one depot and their chunks.
struct DepotManifest {
    /// EDepotFileFlag.CustomExecutable: a file Valve's client customizes per user before it runs.
    static let customExecutableFlag: UInt32 = 0x80
    private static let payloadMagic: UInt32 = 0x71F617D0
    /// Cardinality budgets keep a bounded manifest from expanding into an
    /// unbounded number of Swift collection elements while retaining ample
    /// room for large depots.
    private static let maximumFileEntries = 100_000
    private static let maximumChunkEntries = 250_000
    let depotID: UInt32
    let manifestGID: UInt64
    let creationTime: UInt32
    var totalUncompressedSize: UInt64
    var totalCompressedSize: UInt64
    var files: [FileEntry] = []

    struct FileEntry {
        let filename: String
        let size: UInt64
        let flags: UInt32
        var chunks: [ChunkEntry]

        var isDirectory: Bool { flags & 0x40 != 0 }
    }

    struct ChunkEntry {
        let sha: Data           // 20-byte SHA-1 hash (used as chunk ID)
        let crc: UInt32         // Adler-32 checksum of uncompressed data
        let offset: UInt64      // Offset within the file
        let compressedSize: UInt32
        let uncompressedSize: UInt32

        /// Hex string of SHA hash (used in CDN URLs)
        var shaHex: String {
            sha.map { String(format: "%02x", $0) }.joined()
        }
    }

    // MARK: - Parsing

    /// Parse a depot manifest from binary data. Modern CDN payloads have an
    /// 8-byte binary header before the ContentManifestPayload protobuf, and
    /// filenames may be base64(AES-CBC depot-key) — pass depotKey to decode them.
    static func parse(depotID: UInt32, manifestGID: UInt64, data: Data, depotKey: Data? = nil) throws -> DepotManifest {
        let data = Data(data) // Normalize indices before constructing validated ranges.
        guard data.count >= 4, data.count <= ContentDecryptor.maximumManifestBytes else {
            throw SteamError.manifestFetchFailed("Manifest data is outside the byte limit")
        }

        // ContentManifestPayload starts with tag 0x0a (field 1, length-delimited).
        // Otherwise the blob is: 8B header (4B magic + 4B payloadLen) + protobuf
        // + a signature trailer — bound the payload by the header's length.
        let payload: Data
        if data.first == 0x0A {
            payload = data
        } else {
            guard data.count >= 8 else {
                throw SteamError.manifestFetchFailed("Manifest header too small")
            }
            let magic = data[0..<4].withUnsafeBytes {
                UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self))
            }
            guard magic == payloadMagic else {
                throw SteamError.manifestFetchFailed("Invalid manifest payload magic")
            }
            let encodedLength = data[4..<8].withUnsafeBytes {
                UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self))
            }
            guard encodedLength > 0, let len = Int(exactly: encodedLength) else {
                throw SteamError.manifestFetchFailed("Invalid manifest payload length")
            }
            let (end, overflow) = 8.addingReportingOverflow(len)
            guard !overflow, end <= data.count else {
                throw SteamError.manifestFetchFailed("Manifest payload extends past its container")
            }
            payload = Data(data[8..<end])
        }

        var manifest = DepotManifest(
            depotID: depotID,
            manifestGID: manifestGID,
            creationTime: 0,
            totalUncompressedSize: 0,
            totalCompressedSize: 0
        )

        try parseManifestPayload(data: Data(payload), manifest: &manifest, depotKey: depotKey)

        return manifest
    }

    /// Parse the manifest's serialized file list
    private static func parseManifestPayload(data: Data, manifest: inout DepotManifest, depotKey: Data?) throws {
        // The manifest is a protobuf message: ContentManifestPayload
        // Field 1 (repeated): ContentManifestPayload.FileMapping
        //   Field 1: filename (string)
        //   Field 2: size (uint64)
        //   Field 3: flags (uint32)
        //   Field 6 (repeated): ContentManifestPayload.FileMapping.ChunkData
        //     Field 1: sha (bytes, 20)
        //     Field 2: crc (fixed32)
        //     Field 3: offset (uint64)
        //     Field 4: cb_compressed (uint32)
        //     Field 5: cb_original (uint32)

        var decoder = ProtobufDecoder(data)
        var totalUncompressed: UInt64 = 0
        var totalCompressed: UInt64 = 0
        var fileCount = 0
        var chunkCount = 0

        while let tag = try decoder.readTag() {
            switch tag.fieldNumber {
            case 1: // FileMapping
                guard fileCount < maximumFileEntries else {
                    throw SteamError.manifestFetchFailed("Manifest has too many files")
                }
                fileCount += 1
                let fileData = try decoder.readBytes()
                if let entry = try parseFileEntry(from: fileData, depotKey: depotKey,
                                                  chunkCount: &chunkCount) {
                    let (newUncompressed, uncompressedOverflow) = totalUncompressed.addingReportingOverflow(entry.size)
                    guard !uncompressedOverflow else {
                        throw SteamError.manifestFetchFailed("Manifest file sizes overflow")
                    }
                    totalUncompressed = newUncompressed
                    for chunk in entry.chunks {
                        let (newCompressed, compressedOverflow) = totalCompressed.addingReportingOverflow(UInt64(chunk.compressedSize))
                        guard !compressedOverflow else {
                            throw SteamError.manifestFetchFailed("Manifest chunk sizes overflow")
                        }
                        totalCompressed = newCompressed
                    }
                    manifest.files.append(entry)
                }
            default:
                try decoder.skip(wireType: tag.wireType)
            }
        }

        manifest.totalUncompressedSize = totalUncompressed
        manifest.totalCompressedSize = totalCompressed
    }

    /// Encrypted filenames are base64'd AES-256-CBC ciphertext (depot key,
    /// embedded IV). Base64 can legitimately contain '/', so don't guard on
    /// separators — attempt the decode and keep it only if the result is sane.
    private static func decryptFilename(_ name: String, depotKey: Data?) -> String {
        let stripped = name.filter { !$0.isWhitespace }
        func fail(_ why: String) -> String {
            SteamLog.trace("filename decrypt failed (\(why))")
            return name
        }
        guard let depotKey else { return fail("no key") }
        guard let cipher = Data(base64Encoded: stripped, options: .ignoreUnknownCharacters),
              cipher.count > 16 else { return fail("b64") }
        guard let plain = try? ContentDecryptor.decryptChunk(encryptedData: cipher, depotKey: depotKey) else { return fail("aes") }
        // Plaintext is NUL-padded after PKCS7 unpadding — strip trailing nulls
        var bytes = plain
        while bytes.last == 0 { bytes.removeLast() }
        guard let decoded = String(data: bytes, encoding: .utf8), !decoded.isEmpty else {
            return fail("utf8")
        }
        guard !decoded.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) else { return fail("ctrl") }
        return decoded
    }

    private static func parseFileEntry(from data: Data, depotKey: Data?,
                                       chunkCount: inout Int) throws -> FileEntry? {
        var decoder = ProtobufDecoder(data)
        var filename = ""
        var size: UInt64 = 0
        var flags: UInt32 = 0
        var chunks: [ChunkEntry] = []

        while let tag = try decoder.readTag() {
            switch tag.fieldNumber {
            case 1: filename = try decoder.readString()
            case 2: size = try decoder.readVarint()
            case 3:
                let value = try decoder.readVarint()
                guard let exact = UInt32(exactly: value) else {
                    throw SteamError.manifestFetchFailed("Invalid file flags")
                }
                flags = exact
            case 6: // ChunkData
                guard chunkCount < maximumChunkEntries else {
                    throw SteamError.manifestFetchFailed("Manifest has too many chunks")
                }
                chunkCount += 1
                let chunkData = try decoder.readBytes()
                chunks.append(try parseChunkEntry(from: chunkData))
            default: try decoder.skip(wireType: tag.wireType)
            }
        }

        guard !filename.isEmpty else { return nil }
        guard size <= UInt64(Int64.max) else {
            throw SteamError.manifestFetchFailed("Manifest file size exceeds the platform limit")
        }
        for chunk in chunks {
            let length = UInt64(chunk.uncompressedSize)
            guard chunk.offset <= size, length <= size - chunk.offset else {
                throw SteamError.manifestFetchFailed("Manifest chunk extends past its file")
            }
        }

        let decoded = decryptFilename(filename, depotKey: depotKey)
        // Normalize path separators (Steam uses backslashes)
        let normalizedFilename = decoded.replacingOccurrences(of: "\\", with: "/")

        guard size <= UInt64(Int64.max) else {
            throw SteamError.manifestFetchFailed("File size is not representable")
        }
        try validate(chunks: chunks, fileSize: size)

        return FileEntry(filename: normalizedFilename, size: size, flags: flags, chunks: chunks)
    }

    private static func parseChunkEntry(from data: Data) throws -> ChunkEntry {
        var decoder = ProtobufDecoder(data)
        var sha = Data()
        var crc: UInt32 = 0
        var offset: UInt64 = 0
        var compressedSize: UInt32 = 0
        var uncompressedSize: UInt32 = 0

        while let tag = try decoder.readTag() {
            switch tag.fieldNumber {
            case 1: sha = try decoder.readBytes()
            case 2: crc = try decoder.readFixed32()
            case 3: offset = try decoder.readVarint()
            case 4:
                let value = try decoder.readVarint()
                guard let exact = UInt32(exactly: value) else {
                    throw SteamError.manifestFetchFailed("Invalid uncompressed chunk size")
                }
                uncompressedSize = exact // cb_original
            case 5:
                let value = try decoder.readVarint()
                guard let exact = UInt32(exactly: value) else {
                    throw SteamError.manifestFetchFailed("Invalid compressed chunk size")
                }
                compressedSize = exact // cb_compressed
            default: try decoder.skip(wireType: tag.wireType)
            }
        }

        
        guard sha.count == 20,
              uncompressedSize > 0,
              uncompressedSize <= UInt32(ContentDecryptor.maximumChunkBytes),
              compressedSize > 0,
              compressedSize <= UInt32(ContentDecryptor.maximumCompressedChunkBytes) else {
            throw SteamError.manifestFetchFailed("Manifest chunk metadata exceeds the resource limits")
        }

        return ChunkEntry(
            sha: sha,
            crc: crc,
            offset: offset,
            compressedSize: compressedSize,
            uncompressedSize: uncompressedSize
        )
    }

    /// Every write described by a manifest must fit its declared file, and no
    /// two chunks may claim the same bytes. Gaps and out-of-order chunks are
    /// valid and retain their original download order.
    private static func validate(chunks: [ChunkEntry], fileSize: UInt64) throws {
        var previousEnd: UInt64?
        for chunk in chunks.sorted(by: { $0.offset < $1.offset }) {
            let (end, overflow) = chunk.offset.addingReportingOverflow(UInt64(chunk.uncompressedSize))
            guard !overflow, end <= fileSize, end <= UInt64(Int64.max) else {
                throw SteamError.manifestFetchFailed("Chunk extends past its file")
            }
            if let previousEnd = previousEnd, chunk.offset < previousEnd {
                throw SteamError.manifestFetchFailed("Manifest chunks overlap")
            }
            previousEnd = end
        }
    }
}
