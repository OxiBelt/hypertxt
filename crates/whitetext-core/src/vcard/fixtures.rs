//! The vCards of RFC 6350 and RFC 2426, as printed (with CRLF line
//! breaks and the folds of the documents).

/// RFC 6350 §8, Example: Author's vCard.
pub(crate) const RFC_6350_AUTHOR: &str = "BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
FN:Simon Perreault\r\n\
N:Perreault;Simon;;;ing. jr,M.Sc.\r\n\
BDAY:--0203\r\n\
ANNIVERSARY:20090808T1430-0500\r\n\
GENDER:M\r\n\
LANG;PREF=1:fr\r\n\
LANG;PREF=2:en\r\n\
ORG;TYPE=work:Viagenie\r\n\
ADR;TYPE=work:;Suite D2-630;2875 Laurier;\r\n \
Quebec;QC;G1V 2M2;Canada\r\n\
TEL;VALUE=uri;TYPE=\"work,voice\";PREF=1:tel:+1-418-656-9254;ext=102\r\n\
TEL;VALUE=uri;TYPE=\"work,cell,voice,video,text\":tel:+1-418-262-6501\r\n\
EMAIL;TYPE=work:simon.perreault@viagenie.ca\r\n\
GEO;TYPE=work:geo:46.772673,-71.282945\r\n\
KEY;TYPE=work;VALUE=uri:\r\n \
http://www.viagenie.ca/simon.perreault/simon.asc\r\n\
TZ:-0500\r\n\
URL;TYPE=home:http://nomis80.org\r\n\
END:VCARD\r\n";

/// RFC 2426 §7, the authors' vCards (vCard 3.0), one stream.
pub(crate) const RFC_2426_AUTHORS: &str = "BEGIN:vCard\r\n\
VERSION:3.0\r\n\
FN:Frank Dawson\r\n\
ORG:Lotus Development Corporation\r\n\
ADR;TYPE=WORK,POSTAL,PARCEL:;;6544 Battleford Drive\r\n \
;Raleigh;NC;27613-3502;U.S.A.\r\n\
TEL;TYPE=VOICE,MSG,WORK:+1-919-676-9515\r\n\
TEL;TYPE=FAX,WORK:+1-919-676-9564\r\n\
EMAIL;TYPE=INTERNET,PREF:Frank_Dawson@Lotus.com\r\n\
EMAIL;TYPE=INTERNET:fdawson@earthlink.net\r\n\
URL:http://home.earthlink.net/~fdawson\r\n\
END:vCard\r\n\
\r\n\
\r\n\
BEGIN:vCard\r\n\
VERSION:3.0\r\n\
FN:Tim Howes\r\n\
ORG:Netscape Communications Corp.\r\n\
ADR;TYPE=WORK:;;501 E. Middlefield Rd.;Mountain View;\r\n \
CA; 94043;U.S.A.\r\n\
TEL;TYPE=VOICE,MSG,WORK:+1-415-937-3419\r\n\
TEL;TYPE=FAX,WORK:+1-415-528-4164\r\n\
EMAIL;TYPE=INTERNET:howes@netscape.com\r\n\
END:vCard\r\n";

/// RFC 6352 §6.3.2, the vCard 3.0 of a `PUT` request.
pub(crate) const RFC_6352_PUT: &str = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
FN:Cyrus Daboo\r\n\
N:Daboo;Cyrus\r\n\
ADR;TYPE=POSTAL:;2822 Email HQ;Suite 2821;RFCVille;PA;15213;USA\r\n\
EMAIL;TYPE=INTERNET,PREF:cyrus@example.com\r\n\
NICKNAME:me\r\n\
NOTE:Example VCard.\r\n\
ORG:Self Employed\r\n\
TEL;TYPE=WORK,VOICE:412 605 0499\r\n\
TEL;TYPE=FAX:412 605 0705\r\n\
URL:http://www.example.com\r\n\
UID:1234-5678-9000-1\r\n\
END:VCARD\r\n";
