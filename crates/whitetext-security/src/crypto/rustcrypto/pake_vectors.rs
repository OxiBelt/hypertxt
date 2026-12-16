//! Known answers of the KAM3 groups (RFC 8121), which has no test vectors.
//!
//! They were computed independently of this crate, in Python with the
//! standard library only (`hashlib`, `pow`, and a short affine-coordinate
//! implementation of P-256 and P-521), for user `user`, password `pencil`,
//! realm `testrealm@example.com`, auth-scope `example.com` and the
//! `iso-kam3-dl-2048-sha256`, `iso-kam3-ec-p256-sha256` and
//! `iso-kam3-ec-p521-sha512` algorithms. The secret exponents are hashes
//! of fixed labels. Values are hexadecimal octets: `PI` is the output of
//! PBKDF2 (RFC 8120 §12.2), `T1` and `T2` the hashes of RFC 8121 §3.2,
//! `Z` the session secret both sides compute.

#![allow(dead_code)]

pub(crate) const DL2048_PI: &str =
    "832670dc7562147f11ca9aee868cc1e869e56998d6345b19050596a8f4e591fd";

pub(crate) const DL2048_S_C1: &str = concat!(
    "120e57636fab7255861062d5d88741b1e88028e217242dd55a909bbfab96c563",
    "19fce73dbc8e1eeaab59f6c78f9a0b1554f820079380645f28d034ce54abf127",
    "920e57636fab7255861062d5d88741b1e88028e217242dd55a909bbfab96c563",
    "19fce73dbc8e1eeaab59f6c78f9a0b1554f820079380645f28d034ce54abf127",
    "920e57636fab7255861062d5d88741b1e88028e217242dd55a909bbfab96c563",
    "19fce73dbc8e1eeaab59f6c78f9a0b1554f820079380645f28d034ce54abf127",
    "920e57636fab7255861062d5d88741b1e88028e217242dd55a909bbfab96c563",
    "19fce73dbc8e1eeaab59f6c78f9a0b1554f820079380645f28d034ce54abf127",
);

pub(crate) const DL2048_S_S1: &str = concat!(
    "396387b8b234dd05e87d8e0049461fbd35097da4a16bb597629fb8c7bc1f3656",
    "0aca090b3cc28dfe5d0951be3e00dd895dcb8bd417f75d6b763546e5333ecc68",
    "b96387b8b234dd05e87d8e0049461fbd35097da4a16bb597629fb8c7bc1f3656",
    "0aca090b3cc28dfe5d0951be3e00dd895dcb8bd417f75d6b763546e5333ecc68",
    "b96387b8b234dd05e87d8e0049461fbd35097da4a16bb597629fb8c7bc1f3656",
    "0aca090b3cc28dfe5d0951be3e00dd895dcb8bd417f75d6b763546e5333ecc68",
    "b96387b8b234dd05e87d8e0049461fbd35097da4a16bb597629fb8c7bc1f3656",
    "0aca090b3cc28dfe5d0951be3e00dd895dcb8bd417f75d6b763546e5333ecc68",
);

pub(crate) const DL2048_J: &str = concat!(
    "2ce86d28af011af976f71016207989080b14a09bd8698e5bbd2c9c5a8b1a53b9",
    "bddfcc5901680b95e017976b07c686f573d5c85f566fb9f2899286751aeafe8e",
    "12214c0f6cbcadb15f2088c363ad471db14ab874fa7526b1326f3c497be3c040",
    "8308af8d8e856c2c9ab1caacd1f048eef9ca332dce2a442e7d4f6e4aca761a55",
    "944c1abd3741e3c9231fc23ccbdd1447cd994d125662bbcde8222f99f093eb62",
    "00f043378a613a60114aa9a960d078a210b78ed5d329db7e532254ce2bcd2f57",
    "4642d469a48c1aac6f8d72d0a1859480b3529c092d2755d459750e7646858488",
    "2e1a79781db400054faf78c090bc61cb03dd2fd8adc12ad56e105d9823fb1586",
);

pub(crate) const DL2048_KC1: &str = concat!(
    "ffc7bab1397158f0360e09c31267a3f35d31c5e5de076c91681becf58610ecd7",
    "44e80082db6856b1ead4dfc9ca81ade57c1a2ce195d0385d0bee70cfc18b6029",
    "74c85ca7fba6192143175e2af0d8d8286eadf56d5fb5d329b85e2aeea5d859ea",
    "0755fbab0d4eece197713470481e15c99355ddba7f11ca32c8b7f8ee6bfcdfc2",
    "fcb2f059b8b2b66a185c951cb999e8dd389db72b58e08a455a7bb347b933eadf",
    "9b54f1bf6056661f709ee3b2d34256ea4a0323bb027debf317175e99198061fd",
    "084bf026f2688ecccf7ed728de0401df9bbc203c3d204edd6553b5a089db7261",
    "9b4cf1a1d171a612b82f26554249a4e2d8e69bb46fc9a7308c7b1800be6d79f1",
);

pub(crate) const DL2048_KS1: &str = concat!(
    "6058418cea98ec4717c06ef481629d2693b6bd7bba2cbaa965fa27917ebdb7f4",
    "d13ac8766fc21ee67815bd0eed00bff48842280481b7eb7fae354f8de3e96653",
    "a6e3708a82959b68e0376711997d2697a346be99c7758cb6823a19fd695c9fde",
    "1118fb572e6ccf4fcaada19b90f8cbaa7214b9bfbda9733df57fd9aa36274b54",
    "8d746e860f3858698fb3d39c08c7ef299bbbd7519fd7547b0acd9c647e278b7c",
    "c86b250052cd99ac3fcc774303e65c638fd72ae10a48771c34601ef07f68b619",
    "22da4d78d98ac29ba4602f01e4207fed7105d8dfd34b83ea432fec4a2a51a55a",
    "b24a2fc97f9a46769864a27eb0ef2aafcdcac4a91cbf01aa7391da1e1209d368",
);

pub(crate) const DL2048_T1: &str =
    "3a15ee8220a8b933f316e9a9e1d0d70004b4a7e26c405e7cba7dddca9d269d46";

pub(crate) const DL2048_T2: &str =
    "5dbb02013d6a11cef553809e3cb3e607e6c5b127d25238f60d68ddcc14ea36a5";

pub(crate) const DL2048_Z: &str = concat!(
    "1dd10c90662ebce05d3a63ca24c3a8aadf3caf4a63f09c57a4eb357fd29c7da0",
    "3cf59cec014d4f474e77338042423281f3664efc3a753ddf0e74c225f848f75d",
    "c4c9bd30e486caffa4a0f5aa65dd3bc88862ff957bdb32e5fe37c247a62d4db1",
    "5f45c4641ebc4ff824252b35421318ee996bc31d0a89dc1923208f6c77454d43",
    "52366f7d6205c2a11dbfcccf45fb2dc46cb19d7cbb06709f2a1bea2610fc10ab",
    "4a529292f3d4602fff814bd17b645adaa16b9c779b9a0603838b527d7e0fe0cd",
    "4da0fdfa3e5d8518d8d85dcd6cba3f044fc88b1c6e1f79c4b4c8a66eb4f4e074",
    "42c40d071c6ecf15a1882cc2e924ee1f98a6f9a6fd41abfbb4e6d38116ade6e1",
);

pub(crate) const P256_PI: &str = "37056ed36c10b1bdd46f2734d81a2378227fb7b7fd102a8752039591ebb8d103";

pub(crate) const P256_S_C1: &str =
    "26d890f5cea635f55ca0f88b22b4c2a89bfdc59df60d86bc5f0106f8f8a2fba6";

pub(crate) const P256_S_S1: &str =
    "60bb15361faec6538580671934a4be6309d8a6b91eb7ff216e168adafe91e3f4";

pub(crate) const P256_J: &str = concat!(
    "010d32e0afcf7608d045da7180ac9350c8292c59e267ae45dde0d425c9b93c4e",
    "95",
);

pub(crate) const P256_KC1: &str = concat!(
    "01b6c13055ff8aa51ab39d984b6c03b0424d28e6dfd7c41623b32a9831e77c41",
    "a7",
);

pub(crate) const P256_KS1: &str = concat!(
    "009500d599db66c43c69e467d6f2158222057eb03dec2bc3849e27085f5cc5d2",
    "0d",
);

pub(crate) const P256_T1: &str = "4bc9629ab197a99244d6114617aca134006342f39a93f54c25d26ef759651beb";

pub(crate) const P256_T2: &str = "da2d0f397df2b086eb590cd1316331ec1b5fcc5cde390e92b7b2ed06d9cf1187";

pub(crate) const P256_Z: &str = concat!(
    "017a56fc0f453b42deb397a50a2338bbc26d0f58123be30e3af93af9ae24231d",
    "67",
);

pub(crate) const P521_PI: &str = concat!(
    "d64cd7fb6548d80f1709173f7db801580b19775debf414fd8479b57755bb9e7a",
    "16c89bd6e31cf5e4f075d88d1c219ed321ebf095f6a0c80ecf49df5eea9d25e3",
);

pub(crate) const P521_S_C1: &str = concat!(
    "00003fd887961bcf1c2ec49fc773b1485825db4abe61e49f97845ab2e9c5d81a",
    "2a658644bbae16c0e9d9bdfc6166f7ca46b403faa6c779c5079139e41df4bf4d",
    "d3f7",
);

pub(crate) const P521_S_S1: &str = concat!(
    "000044407912744a5a63c8ba8611ac283dff3cdda65226e4bb209f878ff7a5dd",
    "23b2a192146168c0cca27b5b3dc92f9e153db1b628a3b8e464ccf3bd01965026",
    "834c",
);

pub(crate) const P521_J: &str = concat!(
    "02422a47fd585d8fd123831ba5895e4b23f39bbc324b877241ffa5a619d73f9e",
    "26610b943564a4b3f3fddc849f7f7a11f7d1a3b42b7effe27c733556c29b4d8d",
    "02ba",
);

pub(crate) const P521_KC1: &str = concat!(
    "002cb9e0fec06476bca0ed5267971335e08d8024c96f295b2eaa8ad37c6e484d",
    "7b5355c48851bed1195708bfe61ffff9fe770eb55f12885e79536cc5a2f36947",
    "8956",
);

pub(crate) const P521_KS1: &str = concat!(
    "0272fd045970dbd81dba52efd888c9d55b6c148bf8ea75f38da9bf9adefb9657",
    "c8648cec4b3b7ff183de7caf46e26cf3e9c126cd3c8f555172c40acaf76e332f",
    "977b",
);

pub(crate) const P521_T1: &str = concat!(
    "acc973201a2f36e053e06f73566fd7cf21198325781c2ad6f09083246dea9e11",
    "184ccaa4ce079c7912fa1cfba264605cfa5e22c788864525aef11e12524c9d8c",
);

pub(crate) const P521_T2: &str = concat!(
    "43d6a1eda2aafd530e60587c2cc8e7595e51f32d7d01f5e0b814af2860bd5dd4",
    "af615d248ff31be953b3a407d393ef732cc7bea141a8a7f9081a3dab5813e62b",
);

pub(crate) const P521_Z: &str = concat!(
    "030d43cdcaf33afa3b80f5fb0e2e5904b806cbe9fa7ade816c6a4e087aeac6b0",
    "9edabf70ef6064c8ec7a67d5282a9ee35152325fc41138d5715a1c44c538dca8",
    "9083",
);

/// The smallest non-residue modulo the 2048-bit prime: in range, but
/// outside the subgroup of order r.
pub(crate) const DL2048_NON_RESIDUE: u8 = 11;

/// The smallest x with no point on P-256.
pub(crate) const P256_NO_POINT_X: u8 = 1;

/// The smallest x with no point on P-521.
pub(crate) const P521_NO_POINT_X: u8 = 3;

pub(crate) const DL2048_J_CANCEL: &str = concat!(
    "7da34351318c1fd1216a3809c96887dc12f24dc86fce4e9c3fd0f884dd9d0ac1",
    "adba7c7bab36b18be8b60b3103bb7e385d8883a53dfb38cc1f8949b6a7d13ead",
    "ca322c193b12905d8852a4e6b383a8991149f4017b139b7fe979594e6d3d3e80",
    "778035ccdd57e79f1dc53d0ce0c3727114574e0d5bd89651db4478ecfca4a50c",
    "096ce1df98604c6ff1d3d648e90d529a2bcf8ff1ca6fb82bcd0dd6d1bd4103f4",
    "d46879f2912c9a0b371cf029f35f404dd6949987e6a2948503559ee3dab2c8d4",
    "bbc249c5970b179ef04d2f9da08478e237e6f1c7ba8fea3754f17e80b9629efa",
    "bb5cca151a55fc1a8fa968241a6b611541e45961aa97407d9f478dae701ccae1",
);

pub(crate) const P256_J_CANCEL: &str = concat!(
    "0037c1d2cad967a1c29f6f65c9de4396d851ee96b9dfaa521ee207015d3c092a",
    "9c",
);

pub(crate) const P256_ZERO_DIV_T1: &str =
    "a12e965aa4967847f0535eaa80ea1e3aaf4839c6f0952d421f84fb98587d31ad";

pub(crate) const P256_ZERO_DIV_PI: &str =
    "e7e464a93aafa4551047cb9e05d0be76d1b0adfa8228a73566f5abc832228343";
