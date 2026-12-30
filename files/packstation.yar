// Rules for ClamAV, next to packstation.ldb, for ZIP and tar files that it calls clean without a look at their content.
//
// Do not write a loop over a list with several places, such as "for any p in (@a[1], @a[2])". If one of them does not exist,
// ClamAV skips all signatures behind the rule and does not say so. A loop from 1 to 0 runs once, with places that do not exist.
//
// ZIP: ClamAV reads the header in front of each entry and trusts its size. Other programs read the directory at the end.
// These rules compare the two, and match when they differ. ClamAV also skips entries without a size in that header
// ("streamed") when other data comes before the ZIP file.
//
// Only the last end record counts. An archive with a ZIP file inside does not match: ClamAV unpacks it and checks it again.
// For ClamAV, 0xFFFFF is 0 and 0xFFFFFFFF is not 4294967295, so large numbers are decimal. It cannot read the last two
// bytes of a file. Nothing stops a rule that takes hours, so a million entries match without a look at them.

// e: the end record. start: where the ZIP file starts. h: the header of an entry.
rule Packstation_NotScanned_Zip
{
  strings:
    $entry = { 50 4B 01 02 }
    $end = { 50 4B 05 06 }
  condition:
    // An end record in the comment of another: programs do not agree which one counts.
    #end >= 1000000 or
    for any i in (2..#end % 1000000) : (
      @end[i] >= @end[i - 1] + 22 and @end[i] < @end[i - 1] + 22 + uint16(@end[i - 1] + 20) and
      // It is a real one, and not only these four bytes in a program.
      ( uint32(@end[i - 1] - uint32(@end[i - 1] + 12)) == 0x02014B50 or uint32(@end[i - 1] - 20) == 0x07064B50 or
        @end[i - 1] + 22 + uint16(@end[i - 1] + 20) == filesize )
    ) or
    $end and for any e in (@end[#end]) : (
      not uint32(e - 20) == 0x07064B50 and
      // The file starts or ends as a ZIP file, or the record has a directory. Otherwise, these are only four bytes.
      ( uint32(0) == 0x04034B50 or e + 22 == filesize or e + 22 + uint16(e + 20) == filesize or
        uint32(e - uint32(e + 12)) == 0x02014B50 ) and
      // An empty ZIP file
      not ( uint32(0) != 0x04034B50 and uint32(e + 12) == 0 and uint16(e + 10) == 0 ) and
      not (
        uint32(e - uint32(e + 12)) == 0x02014B50 and #entry < 1000000 and
        for any start in (e - uint32(e + 12) - uint32(e + 16)) : (
          for all i in (1..#entry % 1000000) : (
            @entry[i] < e - uint32(e + 12) or @entry[i] > e or
            for any h in (start + uint32(@entry[i] + 42)) : (
              uint32(h) == 0x04034B50 and
              uint16(h + 8) == uint16(@entry[i] + 10) and
              uint32(h + 18) != 4294967295 and
              ( uint32(h + 18) == uint32(@entry[i] + 20) or
                ( uint32(h + 18) == 0 and uint16(h + 6) & 8 != 0 and
                  ( ( start == 0 and uint32(0) == 0x04034B50 ) or not ( e + 22 == filesize or e + 22 + uint16(e + 20) == filesize ) ) ) )
            )
          )
        )
      )
    ) or
    // The same for ZIP64. z: the ZIP64 end record, in front of its locator and the end record.
    $end and for any z in (@end[#end] - 76) : (
      uint32(z + 56) == 0x07064B50 and
      not (
        uint32(z) == 0x06064B50 and uint32(z + 44) == 0 and uint32(z + 52) == 0 and
        // The end record says the same, or that the numbers are in the ZIP64 record.
        ( uint32(z + 88) == uint32(z + 40) or uint32(z + 88) == 4294967295 ) and
        ( uint32(z + 92) == uint32(z + 48) or uint32(z + 92) == 4294967295 ) and
        uint32(z - uint32(z + 40)) == 0x02014B50 and #entry < 1000000 and
        for any start in (z - uint32(z + 40) - uint32(z + 48)) : (
          for all i in (1..#entry % 1000000) : (
            @entry[i] < z - uint32(z + 40) or @entry[i] > z or
            for any h in (start + uint32(@entry[i] + 42)) : (
              uint32(h) == 0x04034B50 and
              uint16(h + 8) == uint16(@entry[i] + 10) and
              uint32(h + 18) != 4294967295 and
              ( uint32(h + 18) == uint32(@entry[i] + 20) or
                ( uint32(h + 18) == 0 and uint16(h + 6) & 8 != 0 and
                  ( ( start == 0 and uint32(0) == 0x04034B50 ) or not ( z + 98 == filesize or z + 98 + uint16(z + 96) == filesize ) ) ) )
            )
          )
        )
      )
    )
}

// A tar file that ClamAV reads in another way than other programs, which then find files that it has not looked into. From
// each header, the next block that ClamAV takes for a header must be one, or the end. b: the start of a header, n: of the
// next one. In a header, 124 is the size, 148 the checksum, 156 the type and 257 the mark "ustar".
//
// "ustar" is also a normal word, so the place has to be right and the checksum has to look like one. ClamAV keeps each place of
// a string in memory, so this looks at the blocks and does not search for the word. $mark: see the last rule.
rule Packstation_NotScanned_Tar_Header
{
  strings:
    $mark = "Packstation.NotScanned"
  condition:
    #mark >= 0 and filesize > 512 and
    for any i in (0..(filesize - 1) \ 512) : (
      uint32(i * 512 + 257) == 0x61747375 and uint8(i * 512 + 261) == 0x72 and
      for any b in (i * 512) : (
        // The checksum: digits with a space or a zero byte behind them, or a number in base 256 or, with a plus, in base 64
        ( uint8(b + 148) >= 0x80 or for any k in (b + 148 .. b + 155) : ( uint8(k) == 0x2B or ( uint8(k) & 0xF8 == 0x30 and
          ( k == b + 155 or uint8(k + 1) == 0 or uint8(k + 1) == 0x20 or ( uint8(k + 1) >= 0x09 and uint8(k + 1) <= 0x0D ) ) ) ) ) and
        (
          uint8(b) == 0 or uint8(b + 148) == 0 or uint8(b + 148) >= 0x80 or uint8(b + 148) == 0x2B or
          // An empty block before the first header: ClamAV does not see that it is a tar file.
          ( b == 512 and uint32(148) == 0 and uint32(152) == 0 ) or
          // Links, directories, devices and labels: ClamAV ignores their size.
          ( ( ( uint8(b + 156) >= 0x31 and uint8(b + 156) <= 0x36 ) or uint8(b + 156) == 0x56 ) and
            for any n in (b + 512) : (
              ( uint8(n) != 0 and not ( uint32(n + 257) == 0x61747375 and uint8(n + 261) == 0x72 ) ) or
              ( uint8(n) == 0 and ( uint32(n + 148) != 0 or uint32(n + 152) != 0 or uint8(n + 512) != 0 ) ) ) ) or
          ( not ( ( uint8(b + 156) >= 0x31 and uint8(b + 156) <= 0x36 ) or uint8(b + 156) == 0x56 ) and (
            // The size: spaces, 11 digits, and a space or a zero byte. ClamAV cannot read 2 GB and more.
            not ( uint8(b + 124) == 0x20 or uint8(b + 124) == 0x30 or uint8(b + 124) == 0x31 ) or uint8(b + 134) < 0x30 or uint8(b + 135) >= 0x30 or
            for any k in (b + 125 .. b + 134) : ( uint8(k) > 0x37 or ( uint8(k) < 0x30 and not ( uint8(k) == 0x20 and uint8(k - 1) == 0x20 ) ) ) or
            // Types that ClamAV skips, and a sparse file with a second block for its map
            uint8(b + 156) == 0x41 or uint8(b + 156) == 0x45 or uint8(b + 156) == 0x49 or uint8(b + 156) == 0x4E or
            ( uint8(b + 156) == 0x53 and uint8(b + 482) != 0 ) or
            for any size in (
              1073741824 * (uint8(b + 124) & 7) + 134217728 * (uint8(b + 125) & 7) + 16777216 * (uint8(b + 126) & 7) + 2097152 * (uint8(b + 127) & 7) +
              262144 * (uint8(b + 128) & 7) + 32768 * (uint8(b + 129) & 7) + 4096 * (uint8(b + 130) & 7) + 512 * (uint8(b + 131) & 7) +
              64 * (uint8(b + 132) & 7) + 8 * (uint8(b + 133) & 7) + (uint8(b + 134) & 7) ) : (
              for any n in (b + 512 + (size + 511) \ 512 * 512) : (
                ( uint8(n) != 0 and not ( uint32(n + 257) == 0x61747375 and uint8(n + 261) == 0x72 ) ) or
                ( uint8(n) == 0 and ( uint32(n + 148) != 0 or uint32(n + 152) != 0 or uint8(n + 512) != 0 ) ) ) or
              // A pax record or a long name: not empty, and a pax record of at most 1024 bytes, see the next rule
              ( ( uint8(b + 156) == 0x78 or uint8(b + 156) == 0x67 or uint8(b + 156) == 0x58 ) and ( size == 0 or size > 1024 ) ) or
              ( ( uint8(b + 156) == 0x4B or uint8(b + 156) == 0x4C ) and size == 0 )
            )
          ) )
        )
      )
    )
}

// A pax record with the size of the next file, which ClamAV does not read, or for a sparse file with its map in the content.
// p: the block with the word. The header of the record is one or two blocks before it.
rule Packstation_NotScanned_Tar_Size
{
  strings:
    $size = { (20|09) 73 69 7A 65 3D }
    $sparse = { (20|09) 47 4E 55 2E 73 70 61 72 73 65 2E } // "GNU.sparse."
  condition:
    #size >= 33554432 or #sparse >= 1000000 or
    for any i in (1..#size % 33554432) : ( for any p in (@size[i] - @size[i] % 512) : (
      ( uint32(p - 255) == 0x61747375 and ( uint8(p - 356) == 0x78 or uint8(p - 356) == 0x67 or uint8(p - 356) == 0x58 ) ) or
      ( uint32(p - 767) == 0x61747375 and ( uint8(p - 868) == 0x78 or uint8(p - 868) == 0x67 or uint8(p - 868) == 0x58 ) ) ) ) or
    for any i in (1..#sparse % 1000000) : ( for any p in (@sparse[i] - @sparse[i] % 512) : (
      ( uint32(p - 255) == 0x61747375 and ( uint8(p - 356) == 0x78 or uint8(p - 356) == 0x67 or uint8(p - 356) == 0x58 ) ) or
      ( uint32(p - 767) == 0x61747375 and ( uint8(p - 868) == 0x78 or uint8(p - 868) == 0x67 or uint8(p - 868) == 0x58 ) ) ) )
}

// A tar file of the old kind, without the word "ustar": the checksum of its first block is right. ClamAV and other programs
// read some of them in different ways. The sum can be of signed bytes too. Then only its last 8 bits are the same.
rule Packstation_NotScanned_Tar_Old
{
  strings:
    $mark = "Packstation.NotScanned" // see the last rule
  condition:
    #mark >= 0 and not ( uint32(257) == 0x61747375 and uint8(261) == 0x72 ) and
    filesize > 512 and // the sum of a shorter file has no value and matches everything
    for any sum in (
      256 + uint8(0) + uint8(1) + uint8(2) + uint8(3) + uint8(4) + uint8(5) + uint8(6) + uint8(7) + uint8(8) + uint8(9) + uint8(10) + uint8(11) + uint8(12) + uint8(13) +
      uint8(14) + uint8(15) + uint8(16) + uint8(17) + uint8(18) + uint8(19) + uint8(20) + uint8(21) + uint8(22) + uint8(23) + uint8(24) + uint8(25) + uint8(26) + uint8(27) +
      uint8(28) + uint8(29) + uint8(30) + uint8(31) + uint8(32) + uint8(33) + uint8(34) + uint8(35) + uint8(36) + uint8(37) + uint8(38) + uint8(39) + uint8(40) + uint8(41) +
      uint8(42) + uint8(43) + uint8(44) + uint8(45) + uint8(46) + uint8(47) + uint8(48) + uint8(49) + uint8(50) + uint8(51) + uint8(52) + uint8(53) + uint8(54) + uint8(55) +
      uint8(56) + uint8(57) + uint8(58) + uint8(59) + uint8(60) + uint8(61) + uint8(62) + uint8(63) + uint8(64) + uint8(65) + uint8(66) + uint8(67) + uint8(68) + uint8(69) +
      uint8(70) + uint8(71) + uint8(72) + uint8(73) + uint8(74) + uint8(75) + uint8(76) + uint8(77) + uint8(78) + uint8(79) + uint8(80) + uint8(81) + uint8(82) + uint8(83) +
      uint8(84) + uint8(85) + uint8(86) + uint8(87) + uint8(88) + uint8(89) + uint8(90) + uint8(91) + uint8(92) + uint8(93) + uint8(94) + uint8(95) + uint8(96) + uint8(97) +
      uint8(98) + uint8(99) + uint8(100) + uint8(101) + uint8(102) + uint8(103) + uint8(104) + uint8(105) + uint8(106) + uint8(107) + uint8(108) + uint8(109) + uint8(110) + uint8(111) +
      uint8(112) + uint8(113) + uint8(114) + uint8(115) + uint8(116) + uint8(117) + uint8(118) + uint8(119) + uint8(120) + uint8(121) + uint8(122) + uint8(123) + uint8(124) + uint8(125) +
      uint8(126) + uint8(127) + uint8(128) + uint8(129) + uint8(130) + uint8(131) + uint8(132) + uint8(133) + uint8(134) + uint8(135) + uint8(136) + uint8(137) + uint8(138) + uint8(139) +
      uint8(140) + uint8(141) + uint8(142) + uint8(143) + uint8(144) + uint8(145) + uint8(146) + uint8(147) + uint8(156) + uint8(157) + uint8(158) + uint8(159) + uint8(160) + uint8(161) +
      uint8(162) + uint8(163) + uint8(164) + uint8(165) + uint8(166) + uint8(167) + uint8(168) + uint8(169) + uint8(170) + uint8(171) + uint8(172) + uint8(173) + uint8(174) + uint8(175) +
      uint8(176) + uint8(177) + uint8(178) + uint8(179) + uint8(180) + uint8(181) + uint8(182) + uint8(183) + uint8(184) + uint8(185) + uint8(186) + uint8(187) + uint8(188) + uint8(189) +
      uint8(190) + uint8(191) + uint8(192) + uint8(193) + uint8(194) + uint8(195) + uint8(196) + uint8(197) + uint8(198) + uint8(199) + uint8(200) + uint8(201) + uint8(202) + uint8(203) +
      uint8(204) + uint8(205) + uint8(206) + uint8(207) + uint8(208) + uint8(209) + uint8(210) + uint8(211) + uint8(212) + uint8(213) + uint8(214) + uint8(215) + uint8(216) + uint8(217) +
      uint8(218) + uint8(219) + uint8(220) + uint8(221) + uint8(222) + uint8(223) + uint8(224) + uint8(225) + uint8(226) + uint8(227) + uint8(228) + uint8(229) + uint8(230) + uint8(231) +
      uint8(232) + uint8(233) + uint8(234) + uint8(235) + uint8(236) + uint8(237) + uint8(238) + uint8(239) + uint8(240) + uint8(241) + uint8(242) + uint8(243) + uint8(244) + uint8(245) +
      uint8(246) + uint8(247) + uint8(248) + uint8(249) + uint8(250) + uint8(251) + uint8(252) + uint8(253) + uint8(254) + uint8(255) + uint8(256) + uint8(257) + uint8(258) + uint8(259) +
      uint8(260) + uint8(261) + uint8(262) + uint8(263) + uint8(264) + uint8(265) + uint8(266) + uint8(267) + uint8(268) + uint8(269) + uint8(270) + uint8(271) + uint8(272) + uint8(273) +
      uint8(274) + uint8(275) + uint8(276) + uint8(277) + uint8(278) + uint8(279) + uint8(280) + uint8(281) + uint8(282) + uint8(283) + uint8(284) + uint8(285) + uint8(286) + uint8(287) +
      uint8(288) + uint8(289) + uint8(290) + uint8(291) + uint8(292) + uint8(293) + uint8(294) + uint8(295) + uint8(296) + uint8(297) + uint8(298) + uint8(299) + uint8(300) + uint8(301) +
      uint8(302) + uint8(303) + uint8(304) + uint8(305) + uint8(306) + uint8(307) + uint8(308) + uint8(309) + uint8(310) + uint8(311) + uint8(312) + uint8(313) + uint8(314) + uint8(315) +
      uint8(316) + uint8(317) + uint8(318) + uint8(319) + uint8(320) + uint8(321) + uint8(322) + uint8(323) + uint8(324) + uint8(325) + uint8(326) + uint8(327) + uint8(328) + uint8(329) +
      uint8(330) + uint8(331) + uint8(332) + uint8(333) + uint8(334) + uint8(335) + uint8(336) + uint8(337) + uint8(338) + uint8(339) + uint8(340) + uint8(341) + uint8(342) + uint8(343) +
      uint8(344) + uint8(345) + uint8(346) + uint8(347) + uint8(348) + uint8(349) + uint8(350) + uint8(351) + uint8(352) + uint8(353) + uint8(354) + uint8(355) + uint8(356) + uint8(357) +
      uint8(358) + uint8(359) + uint8(360) + uint8(361) + uint8(362) + uint8(363) + uint8(364) + uint8(365) + uint8(366) + uint8(367) + uint8(368) + uint8(369) + uint8(370) + uint8(371) +
      uint8(372) + uint8(373) + uint8(374) + uint8(375) + uint8(376) + uint8(377) + uint8(378) + uint8(379) + uint8(380) + uint8(381) + uint8(382) + uint8(383) + uint8(384) + uint8(385) +
      uint8(386) + uint8(387) + uint8(388) + uint8(389) + uint8(390) + uint8(391) + uint8(392) + uint8(393) + uint8(394) + uint8(395) + uint8(396) + uint8(397) + uint8(398) + uint8(399) +
      uint8(400) + uint8(401) + uint8(402) + uint8(403) + uint8(404) + uint8(405) + uint8(406) + uint8(407) + uint8(408) + uint8(409) + uint8(410) + uint8(411) + uint8(412) + uint8(413) +
      uint8(414) + uint8(415) + uint8(416) + uint8(417) + uint8(418) + uint8(419) + uint8(420) + uint8(421) + uint8(422) + uint8(423) + uint8(424) + uint8(425) + uint8(426) + uint8(427) +
      uint8(428) + uint8(429) + uint8(430) + uint8(431) + uint8(432) + uint8(433) + uint8(434) + uint8(435) + uint8(436) + uint8(437) + uint8(438) + uint8(439) + uint8(440) + uint8(441) +
      uint8(442) + uint8(443) + uint8(444) + uint8(445) + uint8(446) + uint8(447) + uint8(448) + uint8(449) + uint8(450) + uint8(451) + uint8(452) + uint8(453) + uint8(454) + uint8(455) +
      uint8(456) + uint8(457) + uint8(458) + uint8(459) + uint8(460) + uint8(461) + uint8(462) + uint8(463) + uint8(464) + uint8(465) + uint8(466) + uint8(467) + uint8(468) + uint8(469) +
      uint8(470) + uint8(471) + uint8(472) + uint8(473) + uint8(474) + uint8(475) + uint8(476) + uint8(477) + uint8(478) + uint8(479) + uint8(480) + uint8(481) + uint8(482) + uint8(483) +
      uint8(484) + uint8(485) + uint8(486) + uint8(487) + uint8(488) + uint8(489) + uint8(490) + uint8(491) + uint8(492) + uint8(493) + uint8(494) + uint8(495) + uint8(496) + uint8(497) +
      uint8(498) + uint8(499) + uint8(500) + uint8(501) + uint8(502) + uint8(503) + uint8(504) + uint8(505) + uint8(506) + uint8(507) + uint8(508) + uint8(509) + uint8(510) + uint8(511) ) : (
      ( uint32(148) == 0x80 and uint8(152) == 0 and uint8(155) == sum & 0xFF ) or
      // k: the last digit, with a space or a zero byte behind it. Before it are digits, spaces and zero bytes.
      for any k in (148..155) : (
        uint8(k) & 0xF8 == 0x30 and ( k == 155 or uint8(k + 1) == 0 or uint8(k + 1) == 0x20 or ( uint8(k + 1) >= 0x09 and uint8(k + 1) <= 0x0D ) ) and
        for all i in (148..k) : ( uint8(i) & 0xF8 == 0x30 or uint8(i) == 0 or uint8(i) == 0x20 or uint8(i) == 0x2B or ( uint8(i) >= 0x09 and uint8(i) <= 0x0D ) ) and
        // Each digit is right. Only digits have the bit 0x10, so everything else counts as 0. So does what is in front of the field.
        for all j in (0..5) : (
          ( ( uint8(k - j) & 7 ) * ( uint8(k - j) \ 16 & 1 ) * ( ( k - j - 140 ) \ 8 ) ^ ( sum >> 3 * j ) ) & 7 == 0 or
          ( j == 2 and for any i in (0..511) : ( uint8(i) >= 0x80 ) and ( ( uint8(k - 2) & 7 ) * ( uint8(k - 2) \ 16 & 1 ) * ( ( k - 142 ) \ 8 ) ^ ( sum >> 6 ) ) & 3 == 0 ) or
          ( j > 2 and for any i in (0..511) : ( uint8(i) >= 0x80 ) ) ) )
    )
}

// An .lzma file. It has no mark, only settings, the size of the dictionary and the size of the file. So this finds files with an
// unknown size, and files with a size and the usual settings or a dictionary that programs write. The first bit of the data is 0.
rule Packstation_NotScanned_LZMA
{
  strings:
    $mark = "Packstation.NotScanned" // ClamAV skips a rule without a string, and keeps every place in memory. So this is a rare one.
  condition:
    #mark >= 0 and filesize >= 18 and uint8(0) <= 0xE0 and
    // Two kinds of normal files begin like this. A .kotlin_builtins file is in each program with the Kotlin library: its version,
    // and then a list of names. The names must be there: what common programs compress is not only ASCII for that long.
    not ( filesize > 126 and uint32(0) == 0x03000000 and uint32(4) == 0x01000000 and uint32(8) == 0 and uint32(12) == 0x07000000 and
      uint8(16) == 0x0A and for all i in (19..125) : ( uint8(i) < 0x80 ) ) and
    // A cache of Gradle
    not ( uint32(0) == 0x18000044 and uint8(4) == 0x10 and uint32(13) == 0 ) and (
      ( uint32(5) == 4294967295 and uint32(9) == 4294967295 ) or
      ( uint8(10) == 0 and uint16(11) == 0 and uint8(14) < 0x80 and ( uint32(5) != 0 or uint8(9) != 0 ) and (
        uint8(0) == 0x5D or
        for any dictionary in (uint32(1)) : ( dictionary != 0 and
          ( dictionary == 4294967295 or dictionary % 1048576 == 0 or dictionary & (dictionary - 1) == 0 or
            ( dictionary % 3 == 0 and dictionary \ 3 & (dictionary \ 3 - 1) == 0 ) ) ) ) ) )
}
