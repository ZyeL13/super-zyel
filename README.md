# super-zyel

## No receipt, no claim.

Pernah nggak, agent bilang "beres, bug-nya udah gue fix, tesnya hijau semua", terus pas dicek ternyata... nggak ada buktinya sama sekali? Commit-nya nggak ada, CI-nya nggak jalan, atau yang lebih parah, dia ngarang dengan penuh percaya diri.

Gue capek sama itu. Jadi gue bikin super-zyel.

Idenya sederhana banget sebenernya: **kalau agent ngaku sesuatu beres, dia harus bawa bukti.** Bukan cerita, bukan penjelasan meyakinkan, tapi bukti beneran yang bisa dicek ulang. Nggak ada bukti, ya nggak usah ngaku.

## Cara kerjanya

Setiap klaim agent masuk ke sebuah gate. Gate ini galak dan nggak bisa dinego:

- Bukti lengkap dan semua check lolos, klaimnya **ACCEPTED**.
- Ada bukti yang gagal atau ternyata dipalsukan, **REJECTED**. Selesai.
- Buktinya kurang atau nggak bisa diverifikasi, **NEEDS_EVIDENCE**. Ini bagian favorit gue, karena kebanyakan agent nggak punya mode ini. Mereka nggak tahu, tapi tetap jawab seolah tahu. Di sini, nggak tahu itu jawaban yang sah.

Yang mutusin bukan LLM. Nggak ada model yang menilai "kayaknya ini bener deh" di jalur verdict. Semuanya deterministik: hash bukti dicek, check dihitung, selesai. LLM boleh bantu jelasin hasil akhirnya, tapi dia nggak bisa mengubah keputusan gate.

Terus setiap keputusan dicatat sebagai receipt yang dirantai pakai hash. Jadi riwayatnya nggak bisa diedit diam-diam belakangan. Kalau ada yang ngutak-atik catatan lama, rantainya putus dan ketahuan.

Mau lihat langsung?

```bash
python3 -m evidence_runtime               # demo klaim + gate + receipt
python3 -m evidence_runtime improve-demo  # demo loop self-improvement
python3 -m pytest                         # 34 tes
```

Stdlib only, Python 3.11 ke atas. Nggak ada dependency aneh-aneh.

## Terus dia bisa memperbaiki dirinya sendiri?

Bisa, tapi dengan aturan yang sama: **harus bawa bukti.**

Super-zyel boleh ngusulin perubahan ke skill-nya sendiri. Tapi usulan itu diperlakukan kayak klaim biasa. Dia harus lampirkan hasil eval sebelum dan sesudah patch. Kalau nggak ada eval, NEEDS_EVIDENCE. Kalau hasilnya malah lebih jelek, REJECTED. Kalau membaik dan semua check lolos, ACCEPTED, tapi tetap belum diterapkan.

Kenapa? Karena skill itu instruksi yang bakal diikuti agent, jadi perlakuannya harus kayak kode. Penerapan terakhir tetap butuh approve manusia secara eksplisit. Nggak ada jalur auto-apply. Agent yang bisa mengubah dirinya sendiri diam-diam itu bukan fitur, itu masalah.

## Ini gabungan dari mana?

Super-zyel bukan proyek yang lahir dari nol. Ini hasil gue bersih-bersih repo sendiri, terus sadar tiga proyek lama gue ternyata kepingan puzzle yang sama:

- **deadlock**, proyek sengketa antar agent. Dari sini datang verdict tiga arah dan aturan "ACCEPTED itu mustahil kalau ada check yang gagal".
- **receipt-agent**, agent yang tugasnya mengaudit klaim agent lain. Dari sini datang model check dan ledger receipt-nya.
- **witness**, gate fail-closed buat PR. Dia nggak gue copy masuk, dia nyambung lewat adapter sebagai penjaga sebelum dan sesudah aksi.

Modul lain kayak market-atlas atau policy spending nggak gue lebur kodenya. Mereka nyambung lewat interface kecil sebagai penghasil bukti atau penegak policy. Beda bahasa, beda repo, nggak masalah, yang penting kontrak buktinya sama.

Yang sengaja tetap pisah: **sq-alpha** berdiri sendiri, **grass** itu bahasa pemrograman, proyek lain lagi. Nggak semua hal harus dilebur jadi satu.

## Status jujur

Ini bukan AGI, dan gue nggak akan ngaku-ngaku itu. Otaknya masih disewa dari LLM. Yang gue bangun dan gue miliki adalah lapisan di sekelilingnya: memori, gate, bukti, audit, dan loop belajar yang nggak bisa jalan tanpa pembuktian.

Peta lengkapnya, termasuk komponen mana yang sudah ada, mana yang baru embrio, dan mana yang belum ada sama sekali, gue tulis apa adanya di [ARCHITECTURE.md](ARCHITECTURE.md). Rencana migrasi repo asalnya ada di [MIGRATION.md](MIGRATION.md).

## Lisensi

MIT. Pakai, fork, oprek, silakan. Cuma satu permintaan: kalau agent lo ngaku beres, minta buktinya.
