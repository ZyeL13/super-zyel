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
python3 -m evidence_runtime eval          # jalanin eval suite skill
python3 -m evidence_runtime memory-demo   # demo memori semantik
python3 -m evidence_runtime working-demo  # demo working memory
python3 -m evidence_runtime calibration-demo # demo kalibrasi confidence
python3 -m evidence_runtime plan-demo     # demo plan-as-claims
python3 -m evidence_runtime identity-demo # demo identitas kriptografis
python3 -m evidence_runtime checkpoint-demo # demo checkpoint + proof bundle
python3 -m evidence_runtime anchor-demo   # demo anchor hash checkpoint ke Solana devnet (butuh network)
python3 -m evidence_runtime verify-bundle <bundle.json> --fingerprint <fp> # verifikasi bundle, ter-anchor
python3 -m evidence_runtime verify-bundle <bundle.json> --anchor-pubkey <b58> # verifikasi lawan anchor on-chain devnet
python3 -m evidence_runtime verify-cycle skills/cycles/IMP-REAL-001.json
python3 -m pytest                         # 562 tes
```

Stdlib only, Python 3.11 ke atas. Nggak ada dependency aneh-aneh.

## Terus dia bisa memperbaiki dirinya sendiri?

Bisa, tapi dengan aturan yang sama: **harus bawa bukti.**

Super-zyel boleh ngusulin perubahan ke skill-nya sendiri. Tapi usulan itu diperlakukan kayak klaim biasa, dan angka eval-nya nggak boleh dia karang sendiri. Setiap skill punya eval suite terdaftar yang hash-nya dikunci di registry. Runner tepercaya di repo ini yang menjalankan suite itu ke konten lama dan konten usulan, kasus per kasus, lalu gate menghitung ulang semuanya, termasuk menilai ulang kedua konten terhadap suite-nya. Laporan eval karangan, suite palsu, atau hasil per kasus yang nggak cocok hitungannya, langsung REJECTED. Kalau nggak ada eval, NEEDS_EVIDENCE. Kalau hasilnya malah lebih jelek, REJECTED. Kalau membaik dan semua check lolos, ACCEPTED, tapi tetap belum diterapkan.

Batas jujurnya: runner ini kode tepercaya di repo yang sama, jadi yang bisa mengubah runner, suite, atau registry memang sudah di dalam batas kepercayaan. Yang tertutup adalah pengusul yang mengarang angka. Yang belum tertutup adalah kualitas suite-nya sendiri, kasus eval yang lemah tetap bisa diakali dengan menulis ke arah tesnya.

Kenapa? Karena skill itu instruksi yang bakal diikuti agent, jadi perlakuannya harus kayak kode. Penerapan terakhir tetap butuh approve manusia secara eksplisit. Nggak ada jalur auto-apply. Agent yang bisa mengubah dirinya sendiri diam-diam itu bukan fitur, itu masalah.

Siklus pertamanya sudah kejadian beneran, bukan demo: skill `evidence-first-claims` naik ke v0.1.1 lewat proposal IMP-REAL-001, eval runner membuktikan 10/12 jadi 12/12, gate ACCEPTED, manusia approve, receipt `de1de0e4` tercatat di `skills/receipts.jsonl`. Terus auditor luar nunjuk lubangnya: receipt doang itu nggak membuktikan apa-apa, karena proposal, laporan eval, dan verdict-nya nggak ikut ke-commit, jadi receipt karangan tangan verifikasinya identik. Bener juga. Makanya sekarang jalur apply resminya, `apply_and_record_cycle`, wajib ninggalin artefak lengkap di `skills/cycles/<proposal-id>.json`: target artefaknya dicek sebelum apply, dan kalau nulis artefaknya gagal, apply-nya di-rollback, jadi nggak ada siklus yang diterapkan tanpa artefak lewat jalur itu. (API level bawahnya, `apply_proposal`, masih ada dan memang nggak ninggalin artefak; jaminannya cuma berlaku di jalur resmi tadi, gue tulis apa adanya.) Siapa pun bisa hitung ulang binding artefaknya pakai `verify-cycle`: exit 0 cuma buat PASS bersih, dan PASS bersih itu sekarang artinya spesifik, approval bertanda tangan yang diverifikasi terhadap registry yang di-pin. Approval boolean lama statusnya `PASS-LEGACY`, approval bertanda tangan tapi registry-nya nggak di-pin statusnya `PASS-UNANCHORED`, dua-duanya exit 3 kayak status gap. Approval bertanda tangan tanpa registry buat ngeceknya statusnya `UNVERIFIED` exit 4. FAIL exit 1. Artefak IMP-REAL-001 sendiri hasil rekonstruksi belakangan, dan dia ngaku apa adanya: verdict hash aslinya nggak bisa dihitung ulang karena metadata proposal aslinya nggak kesimpan, jadi statusnya `PASS_WITH_RECONSTRUCTION_GAP` dengan exit 3, bukan PASS bersih. Deklarasi rekonstruksi itu sendiri bukan bukti asal-usul, siapa pun bisa nulis deklarasi, makanya status gap nggak pernah exit 0. Approval manusia waktu itu gue tulis jujur sebagai atestasi operator, bukan bukti identitas kriptografis; sekarang jalur kuatnya sudah ada, lihat bagian identitas di bawah, dan jalur boolean lama tetap gue labeli atestasi apa adanya.

Satu batas lagi yang sekarang kelihatan: skill-nya sudah mentok di plafon suite, 12/12. Patch berikutnya ke skill itu nggak akan bisa lolos gate eval sampai suite-nya ditambah kasus baru yang konten sekarang gagal. Nambah kasus itu perubahan yang harus di-review manusia, bukan diakali agent.

## Terus memorinya gimana?

Sama galaknya. Super-zyel sekarang punya memori semantik, tapi isinya bukan fakta telanjang yang entah datang dari mana. Setiap fakta yang mau masuk harus lewat gate yang sama: subjek, predikat, nilai, siapa yang ngaku, dan bukti yang hash-nya dicek. Ada bukti dan lolos, faktanya dipercaya. Nggak ada bukti, dia disimpan sebagai belum terverifikasi dan nggak akan pernah dikembalikan sebagai fakta terpercaya. Buktinya palsu, ditolak, dan penolakannya ikut tercatat.

Yang paling gue suka: kalau dua fakta terpercaya saling bertabrakan, nggak ada yang diam-diam menang. Dua-duanya disimpan, dua-duanya ditandai contested, dan query terpercaya nggak mengembalikan satu pun sampai konfliknya diselesaikan secara eksplisit lewat supersede yang juga harus bawa bukti dan alasan. Fakta lama yang digantikan tetap ada di store, ditandai superseded, nggak pernah dihapus. Dan setiap hasil query selalu bawa provenance-nya: sumbernya siapa, buktinya apa, verdict dan receipt-nya mana. Nggak ada API yang ngasih nilai doang tanpa asal-usulnya. Confidence juga dihitung dari bukti dan koroborasi sumber berbeda, bukan dikarang yang ngaku; varian ejaan sumber yang sama nggak dihitung berkali-kali, dan fakta yang sudah digantikan confidence-nya dikunci rendah. Pas store dimuat ulang, setiap record diturunkan ulang semantiknya, jadi record karangan yang rantainya rapi tapi isinya mustahil (koroborasi nilai lain, supersede tanpa bukti) gagal dimuat, bukan ikut dihitung.

Batas jujurnya tetap sama kayak bagian lain: provenance membuktikan siapa yang ngaku dan bukti apa yang dia bawa, bukan membuktikan faktanya benar. Bukti karangan yang bentuknya rapi masih bisa lolos skema, dan deteksi konfliknya masih pencocokan subjek+predikat persis, belum ada pemahaman bahasa. Itu gue tulis apa adanya, bukan gue tutup-tutupi.

## Terus working memory sama kalibrasinya gimana?

Working memory itu meja kerja kecilnya: goal, hipotesis, observasi, pertanyaan terbuka, keputusan yang pending. Kapasitasnya dibatasi keras, default 64 item. Kalau penuh, item kedaluwarsa dibuang duluan, terus yang prioritasnya paling rendah dan paling tua, dan pembuangannya tercatat sebagai event, nggak pernah diam-diam. Hipotesis yang saling bertabrakan boleh hidup berdampingan, dilabeli hipotesis apa adanya. Yang penting: item di working memory itu bukan fakta dan nggak dapat kredit fakta sama sekali. Dia baru jadi fakta semantik kalau dipromosikan lewat gate yang sama dengan bukti, tanpa bukti hasilnya unverified dan itemnya tetap di meja. Promosi itu terikat ke itemnya: triple klaim dan sumbernya dideklarasikan pas item masuk meja, promosi yang triple atau sumbernya beda ditolak, dan promosi yang gagal nggak ninggalin fakta terpercaya diam-diam. Item yang sudah kedaluwarsa, walau belum disapu, nggak bisa dipromosikan, diubah, atau dihidupkan lagi. Snapshot-nya juga nggak pernah ngasih konten telanjang, selalu sama sumber, umur, expiry, prioritas, dan link-nya.

Kalibrasi itu sisi sebaliknya: confidence yang dinyatakan dicatat sebelum hasilnya ketahuan, terus hasilnya cuma bisa diresolusi lewat gate dengan bukti. Dari pasangan itu dihitung Brier score, reliability bins, dan ECE. Contoh demonya sengaja dibuat overconfident: 25 prediksi confidence 0,9, yang bener cuma 10, hasilnya Brier 0,49 dan ECE 0,5. Di bawah 20 prediksi teresolusi statusnya `INSUFFICIENT` dan nggak ada angka kalibrasi yang diklaim, karena kalibrasi dari segelintir hasil itu cuma gaya-gayaan. Lantai 20 itu nggak bisa diturunkan lewat parameter, dan rincian per sumber/per jenis/per bin di bawah lantai itu cuma ngasih hitungan, angkanya ditahan. Prediksi dari fakta semantik juga terikat beneran: faktanya harus ada di memori dengan confidence turunan itu, waktu daftarnya waktu registrasi bukan dimundurkan ke waktu fakta dinyatakan, fakta yang sudah diputuskan nggak bisa masuk sebagai prediksi terbuka, dan prediksi fakta cuma bisa diresolusi lewat jalur status fakta, bukan jalur generik. Saran penyesuaian per bin dilaporkan berlabel `suggestion_not_applied`, nggak pernah diterapkan otomatis ke confidence fakta. Confidence fakta semantik juga bisa didaftarkan jadi prediksi pas fakta masuk, dan supersede belakangan meresolusinya jadi salah, tetap lewat gate.

Batas jujurnya: working memory ini store eksplisit, bukan mekanisme atensi, dia nggak mutusin apa yang pantas diperhatikan. Kalibrasi mengukur confidence lawan hasil yang tercatat, bukti hasil tetap kena celah H4 yang sama, dan yang cuma mendaftarkan prediksi gampang bakal kelihatan terkalibrasi bagus di sampel bias yang nggak bisa dideteksi store ini.

## Terus rencananya gimana?

Rencana di sini bukan daftar tugas yang bisa dicentang agent sesuka hati. Plan itu graf langkah, dan setiap langkah adalah klaim yang harus lewat gate yang sama: langkah cuma bisa jadi done kalau buktinya ACCEPTED. Nggak ada tombol "tandai selesai", verdict karangan dari yang ngaku nggak dipercaya, dan progres plan dihitung dari verdict langkah-langkahnya, bukan dilaporkan sendiri.

Aturannya galak kayak yang lain. Langkah yang diklaim sebelum dependensinya beres ditolak mentah-mentah. Langkah tanpa bukti statusnya blocked, bukan done, dan yang bergantung sama dia tetap nunggu. Langkah yang buktinya ditolak bikin plan versi itu gagal dan dependensinya keblokir permanen, jalan keluarnya bukan ngedit riwayat, tapi bikin plan revisi baru yang menggantikan yang lama. Selesainya plan pun bukan deklarasi: penyelesaian diajukan sebagai klaim sendiri, laporannya dibangun planner dari keadaan sebenarnya, dan gate yang mutusin.

Batas jujurnya: planner ini menilai klaim langkah, dia nggak bikin rencana dan nggak menjalankan langkahnya. Bikin rencana tetap kerjaan LLM, menjalankan tetap kerjaan sistem lain. Dependensinya juga masih graf sederhana, belum ada cabang kondisional atau replanning pintar. Itu gue tulis apa adanya.


## Terus siapa yang approve?

Dulu jawabannya lemah: boolean `human_approved` yang dicatat operator. Siapa pun yang bisa nulis artefak bisa nulis `true`. Sekarang ada identitas kriptografis beneran: kunci Ed25519 buat manusia dan agent, registry identitas yang riwayatnya dirantai hash, dan approval berupa tanda tangan atas proposal id + hash konten usulan persis. Approve patch A nggak akan pernah bisa dipakai buat menerapkan patch B. Nonce-nya dicatat di log identitas pas apply, jadi approval yang sama diputar ulang bakal ditolak. Verdict gate juga bisa ditandatangani kunci agent, dan pihak ketiga bisa verifikasi tanpa secret bersama, beda sama HMAC per-proses yang lama. Tapi dua tanda tangan itu nggak dicampuradukkan: HMAC gate membuktikan gate yang memproduksi verdict-nya, tanda tangan identitas membuktikan pemegang scope yang mengesahkannya. Verdict karangan tangan yang cuma ditandatangani agent, tanpa gate pernah jalan, ditolak ledger secara default; kalau operator memang mau mencatatnya, harus opt-in eksplisit dan labelnya `signer-minted`, nggak pernah menyamar jadi hasil gate.

Siklus hidup kuncinya lengkap, bukan cuma fungsi sign: registrasi harus ditandatangani kuncinya sendiri, rotasi ditandatangani kunci lama plus bukti kunci baru beneran dipegang (tanda tangan lama sebelum rotasi tetap valid secara historis, approval baru dari kunci lama ditolak), revokasi bisa oleh kunci itu sendiri atau identitas recovery yang ditunjuk dan masih hidup, kunci kedaluwarsa nggak bisa approve. Dan ini pelajaran dari auditor: **registrasi nggak ngasih kewenangan apa-apa.** Dulu siapa pun yang register bisa ngaku punya semua scope, dan itu lubang beneran. Sekarang identitas baru mulai tanpa scope sama sekali; kewenangan cuma datang dari grant yang ditandatangani pemegang `identity_admin`, dan admin pertama adalah identitas genesis, satu-satunya yang lahir dengan kewenangan, tercatat eksplisit sebagai event pertama registry. Manusia bisa delegasi kewenangan terbatas ke agent: scope-nya jelas, ada expiry, ada batas pakai, rantai delegasinya dicek utuh sampai akarnya setiap kali dipakai, dan delegasi nggak bisa melebihi kewenangan yang dimiliki pemberinya, termasuk soal waktu. Agent yang cuma dikasih `skill_apply` sekali pakai ya cuma bisa itu, sekali.

Batas jujurnya gue tulis gede-gede: Ed25519-nya implementasi Python murni karena runtime ini stdlib-only, dan itu **nggak tahan side-channel**. Buat ancaman penyerang yang bisa ngukur proses signing dari mesin yang sama, ini bukan alatnya. Kustodi kunci juga tanggung jawab operator: file kunci mode 0600 dan symlink ditolak, tapi nggak ada hardware key dan nggak ada enkripsi passphrase. Tanda tangan membuktikan kunci siapa yang approve apa, bukan membuktikan approval-nya benar atau bebas manipulasi. Dan registrasi identitas itu first-come: mengikat id ke manusia beneran tetap urusan di luar sistem. Pelajaran auditor berikutnya: pinning genesis itu dulu cuma tersedia, nggak pernah diwajibkan, jadi registry substitusi yang nggak di-pin tetap menghasilkan label "identity" polos. Sekarang anchoring selalu disebut apa adanya di setiap hasil: `identity-anchored` kalau registry-nya di-pin ke fingerprint genesis atau anchor, `identity-unanchored` kalau nggak. Apply pakai approval bertanda tangan terhadap registry yang nggak di-pin ditolak secara default, harus opt-in eksplisit dan artefaknya mencatat label unanchored itu. Approval bertanda tangan yang diverifikasi tanpa registry statusnya `UNVERIFIED`, nggak pernah menyamar jadi PASS. Jalur lama, boolean approval dan HMAC, tetap ada tapi labelnya nempel di statusnya sendiri, `PASS-LEGACY` dan provenance `legacy-hmac`, bukan cuma di detail kecil.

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


## Terus riwayatnya bisa diaudit orang lain nggak?

Bisa, itu fase 3: **verifiable ledger**. Semua store di runtime ini (receipt, memori, plan, identitas) adalah log append-only yang dirantai hash. Checkpoint adalah pernyataan bertanda tangan yang mengunci head semua store sekaligus: panjangnya, hash terakhirnya, dan Merkle root-nya. Checkpoint-nya sendiri juga dirantai, jadi nggak bisa ada checkpoint sisipan diam-diam.

Dari checkpoint itu bisa diekspor **proof bundle**: isinya checkpoint plus record lengkapnya, atau bukti Merkle buat record tertentu saja. Siapa pun bisa verifikasi bundle itu sendiri pakai `verify-bundle`, tanpa server kita. Tapi "tanpa percaya kita" itu ada syaratnya, dan auditor nangkep gue ngomong terlalu pede di sini: verifier harus punya alasan independen buat percaya penandatangannya, entah fingerprint yang di-pin (`--fingerprint`) atau checkpoint sebelumnya yang sudah dia percaya (`--previous`). Tanpa anchor itu, bundle yang konsisten internal statusnya `PASS-UNANCHORED` dengan exit 3, nggak pernah PASS bersih exit 0, karena history karangan yang ditandatangani kunci yang baru dibuat semenit lalu memang konsisten, tapi bukan berarti bener. Dengan anchor: record diedit, store dipotong, store dihapus total, checkpoint lama diputar ulang, tanda tangan dipalsukan, penandatangan ganti tanpa bukti rotasi, semuanya FAIL. Bahkan bikin checkpoint-nya sendiri sekarang galak: checkpoint yang bakal FAIL di verifier sendiri, misalnya store kepotong dibanding checkpoint sebelumnya atau timestamp-nya ngawur, ditolak pas dibuat, bukan diterbitkan dulu baru ketahuan. Konsistensi prefix-nya bukti beneran gaya RFC 6962, bukan cuma head hash lama yang dipertahankan.

Batas jujurnya: checkpoint membuktikan konsistensi dengan head yang dikunci, bukan kebenaran isinya. Checkpointing juga masih tindakan manual lewat API/CLI, belum ada cadence otomatis di runtime, dan cakupannya dicatat eksplisit di checkpoint-nya termasuk store yang absen. Checkpoint tanpa tanda tangan juga ada, tapi dilabeli lebih lemah apa adanya, nggak pernah menyamar jadi yang bertanda tangan.

## Terus hash-nya dipublikasikan ke mana?

Ke Solana, itu fase 4: **anchoring**, dan statusnya jujur aja: **devnet**. Hash checkpoint dipublish sebagai transaksi memo dari kunci anchoring khusus yang tugasnya cuma bayar fee memo. Yang naik ke chain cuma hash, nomor urut checkpoint, fingerprint penandatangan, dan genesis hash cluster-nya, biar memo devnet nggak identik byte-per-byte sama memo mainnet. Anchor lama format v1 yang sudah terlanjur di devnet tetap bisa diambil, dilabeli `legacy-unbound` apa adanya, dan publish nggak bayar lagi buat menggantinya. Nggak ada record store, nggak ada memori, nggak ada chain-of-thought. Blockchain itu notaris, bukan database.

Cluster-nya sendiri nggak pernah ditebak dari URL. Auditor nangkep versi sebelumnya ngelabeli cluster dari substring URL, jadi endpoint mainnet generik lolos sebagai "custom" dan trik userinfo bisa menyamar jadi devnet. Sekarang endpoint-nya ditanya genesis hash-nya langsung sebelum publish atau fetch dikreditkan. Genesis mainnet ditolak kecuali pengakuan eksplisit ganda, apa pun URL-nya. Genesis yang nggak dikenali itu `custom-unidentified`: publish ditolak kecuali operator mendeklarasikan cluster-nya secara eksplisit, dan deklarasi itu dicatat `declared-not-verified` di setiap record, nggak pernah diam-diam naik kelas jadi terverifikasi.

Verifier bisa cek balik: `verify-bundle --anchor-pubkey <b58>` mengambil anchor dari chain dan mencocokkannya dengan hash checkpoint di bundle, sekalian cluster-nya harus cocok sama ekspektasi verifier (`--anchor-genesis`/`--anchor-cluster`, default-nya genesis devnet; field cluster/status/slot yang diklaim record nggak pernah dipercaya). Kredit anchored itu butuh inklusi on-chain yang dibuktikan fetch provider Solana yang dikenal verifier, dan pengenalan itu cek identitas kelas aslinya, bukan string nama yang bisa dipalsukan objek lain; record dari provider yang dikenal pun evidence-nya diverifikasi ulang, tanpa evidence nggak ada kredit anchored. Kalau provider-nya nggak dikenal tapi record-nya bawa evidence, pesan transaksi bertanda tangan plus memo-nya, itu cuma membuktikan kunci anchoring pernah menandatangani memo-nya, bukan transaksinya pernah mendarat di chain, jadi statusnya `PASS-SIGNED-MEMO` exit 3 dengan `anchored` tetap false, dan memo yang terikat genesis cluster lain nggak dapat kredit apa-apa buat cluster yang diklaim. Bendera `external_publication` yang dideklarasikan objek duck-typed nggak ngasih kredit apa-apa, record tanpa status anchored eksplisit atau tanpa cluster binding juga nggak pernah dikreditkan secara default. Provider tanpa pin, file lokal, atau objek duck-typed tanpa evidence maksimal `PASS-UNANCHORED` berlabel, dan file lokal nggak akan pernah disebut on-chain. Anchor yang diharapkan tapi nggak ada, atau hash-nya beda karena checkpoint-nya diganti, itu FAIL, bukan PASS-UNANCHORED yang disenyapkan. Dan karena siapa pun bisa memo apa pun, yang dihitung cuma memo yang ditandatangani kunci anchoring yang di-pin verifier; signature-nya diverifikasi ulang lokal dari transaksi yang dideskripsikan RPC, jadi RPC yang bohong nggak bisa mengarang anchor tanpa kunci privatnya. Fetch-nya juga nggak percaya hint di listing: semua transaksi di riwayat kunci anchoring diambil dan diverifikasi, dipaginasi sampai riwayatnya habis, dan kalau batas pencariannya kena duluan hasilnya error `search-incomplete` yang eksplisit, bukan "anchor nggak ada" yang diam-diam. Publish juga galak: anchor konflik buat nomor urut yang sama ditolak sebelum fee kebakar, anchor yang sama persis idempotent, kunci yang belum terdanai gagal dengan pesan jelas. Dan publish baru ngaku `anchored` setelah transaksinya teramati confirmed; sebelum itu labelnya `submitted-unconfirmed`. Kiriman yang belum confirmed itu dicatat persisten sebelum transaksi dikirim, dan bentuk aman itu default-nya: path pending diturunkan deterministik dari pubkey anchoring-nya di state dir kanonis, bukan dari lokasi file kunci, jadi kunci yang disalin ke folder lain tetap berbagi state pending yang sama dan nggak bayar dua kali sambil ngaku persisted; publish yang nggak punya path pending sama sekali ditolak, kecuali operator eksplisit menerima risikonya dan itu dilabeli `none-accepted-no-reconciliation` di record-nya. Jadi proses baru atau CLI yang di-run ulang merekonsiliasi kiriman lama dulu sebelum bayar fee kedua, dan file pending yang korup atau dimanipulasi, misalnya tinggi blok validitasnya ngawur jauh ke masa depan, bikin publish gagal sebelum fee kebakar. Publish juga diserialisasi per kunci anchoring, lock di dalam proses plus lockfile antar-proses yang bawa token kepemilikan dan heartbeat: yang melepas lock cuma pemiliknya, lock yang masih hidup nggak bisa dicuri diam-diam, dan kepemilikan dicek ulang persis sebelum transaksi dikirim, jadi dua publish konflik yang balapan nggak bisa dua-duanya anchor dan meracuni nomor urutnya.

Batas jujurnya: anchor membuktikan hash itu sudah ada pada slot sekian dan dipublish kunci anchoring, bukan membuktikan isinya benar. Fetch tetap percaya pandangan RPC soal riwayat, kecuali dicek silang ke endpoint atau explorer lain. Devnet juga bisa reset, jadi anchor devnet itu bukti mekanisme, bukan catatan abadi. Mainnet sengaja belum diaktifkan dan nggak ada jalur CLI yang menyalakannya. Kustodi kunci anchoring tanggung jawab operator, file kunci mode 0600 di luar repo, nggak pernah di-commit.

Satu keputusan yang dikunci: ledger tetap **chain-agnostic**. Solana cuma satu anchoring provider di belakang interface. Kalau provider-nya ganti, cognitive core dan trust engine nggak ikut bergerak.
