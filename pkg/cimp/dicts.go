package cimp

import (
	"slices"
	"strings"
)

// AirlinePrefixes maps 3-digit IATA AWB prefixes to airline names.
var AirlinePrefixes = map[string]string{
	"001": "American Airlines",
	"002": "Cargojet Airways",
	"005": "Continental Airlines (United)",
	"006": "Delta Air Lines",
	"012": "Northwest Airlines (Delta)",
	"014": "Air Canada",
	"016": "United Airlines",
	"020": "Lufthansa Cargo",
	"023": "FedEx Express",
	"027": "Alaska Airlines",
	"037": "US Airways (American)",
	"042": "ABX Air",
	"043": "Dragonair / Cathay Dragon",
	"044": "Aerolíneas Argentinas",
	"045": "LATAM Airlines",
	"047": "TAP Air Portugal",
	"050": "Olympic Air",
	"053": "Aer Lingus",
	"055": "ITA Airways / Alitalia",
	"057": "Air France",
	"061": "Air Seychelles",
	"064": "Czech Airlines",
	"065": "Saudia Cargo",
	"071": "Ethiopian Airlines",
	"072": "Gulf Air",
	"074": "KLM Royal Dutch Airlines",
	"075": "Iberia",
	"077": "EgyptAir",
	"079": "Philippine Airlines",
	"080": "LOT Polish Airlines",
	"081": "Qantas Airways",
	"082": "Brussels Airlines",
	"083": "South African Airways",
	"086": "Air New Zealand",
	"098": "Air India",
	"105": "Finnair",
	"106": "Belarusian Airlines / Belavia",
	"108": "Icelandair",
	"112": "China Cargo Airlines",
	"114": "EL AL Israel Airlines",
	"115": "Air Serbia",
	"117": "SAS Scandinavian Airlines",
	"118": "TAAG Angola Airlines",
	"124": "Air Algérie",
	"125": "British Airways",
	"126": "Garuda Indonesia",
	"127": "GOL Linhas Aéreas",
	"129": "Martinair Cargo",
	"131": "Japan Airlines (JAL)",
	"134": "Avianca Cargo",
	"139": "Aeroméxico",
	"140": "LIAT",
	"141": "flydubai",
	"145": "LATAM Cargo Chile",
	"147": "Royal Air Maroc",
	"157": "Qatar Airways Cargo",
	"160": "Cathay Pacific",
	"165": "Adria Airways",
	"172": "Cargolux Airlines",
	"176": "Emirates SkyCargo",
	"180": "Korean Air Cargo",
	"183": "VARIG / VRG",
	"201": "Air Jamaica",
	"202": "TACA International",
	"205": "ANA All Nippon Airways",
	"214": "Pakistan International Airlines",
	"217": "Thai Airways International",
	"220": "Lufthansa Passenger / Group",
	"229": "Kuwait Airways",
	"230": "Copa Airlines",
	"231": "Lauda Air",
	"232": "Malaysia Airlines",
	"234": "Japan Air System",
	"235": "Turkish Cargo",
	"236": "British Midland",
	"239": "Air Mauritius",
	"250": "Uzbekistan Airways",
	"257": "Austrian Airlines",
	"258": "Air Madagascar",
	"270": "Kalitta Air",
	"279": "JetBlue Airways",
	"288": "AHK Air Hong Kong",
	"297": "China Airlines",
	"301": "Global Aviation",
	"307": "Centurion Air Cargo",
	"312": "IndiGo",
	"324": "Shandong Airlines",
	"330": "Aerotranscargo",
	"369": "Atlas Air",
	"378": "Cayman Airways",
	"390": "Aegean Airlines",
	"403": "Polar Air Cargo",
	"404": "Western Global Airlines",
	"406": "UPS Airlines",
	"416": "National Airlines",
	"421": "Silk Way West Airlines",
	"465": "Air Astana",
	"479": "Shenzhen Airlines",
	"489": "CargoLogicAir",
	"501": "Maersk Air Cargo",
	"512": "Royal Jordanian",
	"514": "Air Arabia",
	"526": "Southwest Airlines",
	"539": "MSC Air Cargo",
	"549": "LATAM Cargo Brasil",
	"555": "Aeroflot",
	"564": "SunExpress",
	"566": "Ukraine International",
	"572": "Moldavian Airlines",
	"575": "Coyne Airways",
	"580": "AirBridgeCargo",
	"603": "SriLankan Airlines",
	"604": "Cameroon Airlines",
	"607": "Etihad Cargo",
	"615": "DHL Air UK / European Air Transport",
	"618": "Singapore Airlines Cargo",
	"624": "Pegasus Airlines",
	"629": "Kenya Airways",
	"631": "Air Greenland",
	"635": "Yemenia",
	"643": "Air Malta",
	"656": "Air Niugini",
	"657": "Air Baltic",
	"675": "Air Macau",
	"695": "EVA Air",
	"700": "CMA CGM Air Cargo",
	"706": "Kenya Airways Cargo",
	"716": "Oman Air",
	"724": "SWISS WorldCargo",
	"729": "Tampa Cargo (Avianca)",
	"738": "Vietnam Airlines",
	"771": "Azerbaijan Airlines",
	"774": "Shanghai Airlines",
	"781": "China Eastern Airlines",
	"784": "China Southern Cargo",
	"800": "Nordwind Airlines",
	"803": "Mandarin Airlines",
	"810": "Amerijet International",
	"825": "XiamenAir",
	"831": "Croatia Airlines",
	"851": "Hong Kong Airlines",
	"865": "ASL Airlines Belgium",
	"870": "Aerosvit",
	"871": "Juneyao Airlines",
	"876": "Sichuan Airlines Cargo",
	"880": "Hainan Airlines",
	"907": "Cargolux Italia",
	"928": "Aerologic",
	"932": "Virgin Atlantic",
	"933": "Nippon Cargo Airlines (NCA)",
	"936": "DHL Aero Expreso",
	"957": "LATAM Cargo Colombia",
	"988": "Asiana Airlines",
	"996": "Air Europa",
	"997": "Biman Bangladesh",
	"999": "Air China Cargo",
}

// FSUStatuses maps IATA FSU milestone status codes to names and descriptions.
var FSUStatuses = map[string][2]string{
	"RCS": {"Received from Shipper", "Cargo and documents accepted by carrier at origin."},
	"RCT": {"Received from Transfer", "Interline cargo received from transferring carrier."},
	"RCF": {"Received from Flight", "Cargo physically received and checked in from arriving flight."},
	"BKD": {"Booked", "Shipment booked on specified flight and date."},
	"FOH": {"Freight on Hand", "Freight physically on hand at terminal awaiting documentation or acceptance."},
	"FPS": {"Freight Stored", "Cargo placed in storage at airline or ground handler facility."},
	"AWR": {"Arrival Documents Received", "Import documentation received prior to or with flight arrival."},
	"MAN": {"Manifested", "Shipment manifested on outbound flight manifest (FFM)."},
	"DEP": {"Departed", "Flight carrying the shipment has departed origin/transit airport."},
	"PRE": {"Prepared for Loading", "Shipment built up in ULD or staged for loading."},
	"TRM": {"Transferred to Manifest", "Shipment transferred to onward carrier manifest."},
	"TFD": {"Transferred", "Physical transfer completed to receiving carrier."},
	"ARR": {"Arrived", "Flight carrying the shipment has arrived at destination/transit airport."},
	"NFD": {"Notified", "Consignee or broker notified of freight arrival."},
	"AWD": {"Arrival Documents Delivered", "Documents handed over to consignee or customs broker."},
	"CCD": {"Customs Cleared", "Customs release obtained for import delivery."},
	"CRC": {"Customs Hold / Exam", "Shipment reported to customs or held for examination."},
	"DDL": {"Door Delivery", "Shipment out for or delivered to consignee door."},
	"DLV": {"Delivered", "Freight physically delivered to consignee or agent."},
	"DIS": {"Discrepancy", "Exception or irregularity reported (see discrepancy subcode such as FDCA/MSCA)."},
	"TGC": {"Transferred to Customs", "Cargo placed under customs custody/warehouse."},
}

// FSUDiscrepancies maps IATA FSU DIS discrepancy codes to meanings.
var FSUDiscrepancies = map[string][2]string{
	"FDCA": {"Found Cargo", "Unmanifested freight found physically on flight or in warehouse."},
	"MSCA": {"Missing Cargo", "Manifested cargo missing upon arrival check-in."},
	"FDAW": {"Found Air Waybill", "Paper AWB documents found without matching freight."},
	"MSAW": {"Missing Air Waybill", "Freight arrived without accompanying air waybill documents."},
	"FDMB": {"Found Mail Bag", "Unmanifested mail bag found."},
	"MSMB": {"Missing Mail Bag", "Manifested mail bag missing."},
	"DMGD": {"Damaged", "Physical damage observed on packaging or ULD."},
	"OVCD": {"Overcarried", "Cargo remained on board past scheduled offload station."},
	"SSPD": {"Short-Shipped", "Part or all of booked shipment left behind at origin/transit."},
	"OVAW": {"Overweight", "Actual scale weight exceeds declared AWB weight."},
	"DELD": {"Delayed", "Shipment delayed beyond originally booked flight."},
	"OFLD": {"Offloaded", "Shipment offloaded from flight due to weight/balance or restriction."},
}

// SpecialHandlingCodes maps IATA SHC 3-letter codes to names and regulatory context.
var SpecialHandlingCodes = map[string][2]string{
	"ACT": {"Active Temperature Controlled", "Active powered container requiring battery/power monitoring."},
	"AOG": {"Aircraft on Ground", "Highest-priority aircraft spare parts for grounded aircraft."},
	"ATT": {"Goods Attached to AWB", "Documents or items physically attached to AWB pouch."},
	"AVI": {"Live Animals", "Live animal shipment subject to IATA LAR."},
	"BIG": {"Outsized", "Cargo exceeding standard ULD/contour dimensions."},
	"BUP": {"Bulk Unitization Program", "Shipper-built intact ULD."},
	"CAO": {"Cargo Aircraft Only", "Dangerous goods prohibited on passenger aircraft."},
	"CAT": {"Cargo Attendant", "Shipment accompanied by escort/attendant."},
	"COL": {"Cool Goods", "Temperature controlled (+2C to +8C)."},
	"COM": {"Company Material", "Airline internal non-revenue company material."},
	"CRT": {"Controlled Room Temp", "Temperature controlled (+15C to +25C)."},
	"DGR": {"Dangerous Goods", "Regulated hazardous material requiring Shipper's Declaration (DGD)."},
	"DIP": {"Diplomatic Mail", "Diplomatic pouch exempt from routine inspection."},
	"EAP": {"e-AWB Priority", "Electronic AWB without paper pouch."},
	"EAT": {"Foodstuffs", "Edible foodstuffs for human or animal consumption."},
	"EAW": {"e-AWB", "Electronic Air Waybill (no paper AWB accompanying freight)."},
	"ECC": {"Electronic Consignment", "Paperless electronic customs/carrier consignment."},
	"ELI": {"Lithium Ion Section II", "Lithium ion batteries packed per IATA PI 965-967 Section II."},
	"ELM": {"Lithium Metal Section II", "Lithium metal batteries packed per IATA PI 968-970 Section II."},
	"ERT": {"Extended Room Temp", "Temperature controlled (+2C to +25C)."},
	"FIL": {"Undeveloped Film", "Light-sensitive photographic film."},
	"FRO": {"Frozen", "Deep-frozen cargo (typically -18C or below)."},
	"HEG": {"Hatching Eggs", "Perishable fertile eggs requiring temperature/handling control."},
	"HEA": {"Heavy Cargo", "Single piece >= 150 kg requiring special floor-loading check."},
	"HUM": {"Human Remains", "Human remains in coffin or urn."},
	"ICE": {"Dry Ice", "Solid carbon dioxide (UN1845) coolant."},
	"LHO": {"Living Human Organs", "Time-critical human organs or blood for transplant."},
	"MAG": {"Magnetized Material", "Magnetic field strength regulated under IATA PI 953."},
	"MDG": {"Medical Devices", "Urgent medical equipment or devices."},
	"MUW": {"Munitions of War", "Military/defense weapons or ammunition under special permit."},
	"NSC": {"Non-Secured Cargo", "Cargo not yet screened for air transport security."},
	"NWP": {"Newspapers / Magazines", "Time-sensitive printed periodicals."},
	"OBX": {"Obnoxious Cargo", "Odorous or objectionable goods requiring segregation."},
	"OHG": {"Overhang", "Cargo overhanging ULD base footprint."},
	"PAC": {"Passenger & Cargo", "Permitted on passenger aircraft."},
	"PEA": {"Hunting Trophies / Animal", "Animal skins, hides, or trophies."},
	"PEF": {"Flowers", "Cut flowers and ornamental plants."},
	"PEM": {"Meat", "Fresh or chilled meat."},
	"PEP": {"Fruits & Vegetables", "Fresh produce."},
	"PER": {"Perishable Cargo", "Temperature/time-sensitive perishables per IATA PCR."},
	"PES": {"Fish / Seafood", "Fresh or chilled seafood."},
	"PIL": {"Pharmaceuticals", "Time- and temperature-sensitive pharmaceuticals."},
	"RCL": {"Cryogenic Liquids", "Class 2.2 deeply refrigerated liquefied gas."},
	"RCM": {"Corrosive", "Class 8 corrosive dangerous goods."},
	"RCX": {"Explosives 1.3C", "Class 1.3C explosive material."},
	"RDS": {"Biological Substance Cat B", "UN3373 diagnostic/clinical specimens."},
	"REQ": {"Excepted Quantities", "Dangerous goods in excepted quantities."},
	"REX": {"Explosives (Restricted)", "Class 1 explosives normally forbidden."},
	"RFG": {"Flammable Gas", "Class 2.1 flammable gas."},
	"RFL": {"Flammable Liquid", "Class 3 flammable liquid."},
	"RFS": {"Flammable Solid", "Class 4.1 flammable solid."},
	"RFW": {"Dangerous When Wet", "Class 4.3 substances emitting flammable gas with water."},
	"RGX": {"Explosives 1.3G", "Class 1.3G pyrotechnics/explosives."},
	"RIS": {"Infectious Substance", "Class 6.2 Category A infectious substance (UN2814/UN2900)."},
	"RLI": {"Fully Regulated Lithium Ion", "UN3480/UN3481 Section IA/IB lithium ion batteries."},
	"RLM": {"Fully Regulated Lithium Metal", "UN3090/UN3091 Section IA/IB lithium metal batteries."},
	"RMD": {"Misc Dangerous Goods", "Class 9 miscellaneous dangerous goods."},
	"RNG": {"Non-Flammable Gas", "Class 2.2 non-flammable, non-toxic gas."},
	"ROP": {"Organic Peroxide", "Class 5.2 organic peroxide."},
	"ROX": {"Oxidizer", "Class 5.1 oxidizing substance."},
	"RPB": {"Toxic Substance", "Class 6.1 toxic material."},
	"RPG": {"Toxic Gas", "Class 2.3 toxic gas."},
	"RRE": {"Radioactive Excepted", "Class 7 radioactive material in excepted package."},
	"RRW": {"Radioactive White-I", "Class 7 Category I-White."},
	"RRY": {"Radioactive Yellow-II/III", "Class 7 Category II-Yellow or III-Yellow."},
	"RSC": {"Spontaneously Combustible", "Class 4.2 spontaneously combustible material."},
	"RXB": {"Explosives 1.4B", "Class 1.4B explosives."},
	"RXC": {"Explosives 1.4C", "Class 1.4C explosives."},
	"RXD": {"Explosives 1.4D", "Class 1.4D explosives."},
	"RXE": {"Explosives 1.4E", "Class 1.4E explosives."},
	"RXG": {"Explosives 1.4G", "Class 1.4G explosives."},
	"RXS": {"Explosives 1.4S", "Class 1.4S explosives."},
	"SAL": {"Surface Air Lifted", "Postal mail carried by air on space-available basis."},
	"SCO": {"Cargo Secure for All-Cargo", "Screened for Cargo Aircraft Only (CAO) security."},
	"SHL": {"Save Human Life", "Life-saving emergency medical/relief cargo."},
	"SHR": {"Secure for High Risk", "Screened under enhanced high-risk cargo security."},
	"SPX": {"Secure for Passenger", "Screened and cleared for Passenger & All-Cargo aircraft."},
	"SWP": {"Sporting Weapons", "Sporting firearms/ammunition per special rules."},
	"VAL": {"Valuable Cargo", "Bullion, currency, gemstones, or declared high-value goods."},
	"VIC": {"Very Important Cargo", "Priority VIP handling."},
	"VUN": {"Vulnerable Cargo", "Pilferage-prone goods (smartphones, luxury goods) below VAL threshold."},
	"WET": {"Wet Cargo", "Cargo containing liquid or ice requiring leak-proof packaging."},
	"XPS": {"Priority Small Package", "Express airport-to-airport courier/small package."},
}

// ULDCodes maps IATA 3-letter Unit Load Device type prefixes to specs.
var ULDCodes = map[string][2]string{
	"AAR": {"Insulated LD-9 Container", "Base 88x125 in, insulated container."},
	"AKE": {"LD-3 Container", "Standard lower-deck half-width container (156x153x163 cm, max ~1,588 kg)."},
	"AKH": {"LD-3-45 Container", "Narrow-body A320/A321 lower-deck container (max ~1,134 kg)."},
	"AKN": {"LD-3 Forkliftable Container", "Forklift-pocket LD-3 container."},
	"AKW": {"LD-3 Widebody Container", "Special LD-3 variant."},
	"ALF": {"LD-6 Container", "Full-width lower-deck contoured container (max ~3,175 kg)."},
	"AMJ": {"Main-Deck M-1 Container", "Main-deck contoured container 96x125 in (max ~6,804 kg)."},
	"AQF": {"LD-8 Container", "Double-contoured lower-deck container (max ~2,450 kg)."},
	"DQF": {"LD-8 Non-Certified", "LD-8 non-structural container."},
	"PAG": {"P1P Pallet", "88x125 in flat aircraft pallet (max ~6,033 kg)."},
	"PAJ": {"P1P Contoured Pallet", "88x125 in pallet with wing/contour."},
	"PLA": {"Half Pallet", "60.4x125 in pallet (max ~3,175 kg)."},
	"PMC": {"P6P Pallet", "96x125 in widebody main/lower-deck pallet (max ~6,804 kg)."},
	"PRA": {"16-ft Pallet", "96x196 in outsized pallet."},
	"RAP": {"Envirotainer LD-9", "Active temperature-controlled LD-9 container."},
	"RKE": {"Active LD-3 Container", "Active temperature-controlled LD-3 container."},
	"RKN": {"Envirotainer LD-3", "Active battery-powered LD-3 pharma container."},
}

// OCICodes maps IATA Other Customs, Security and Regulatory Control Information codes.
var OCICodes = map[string][2]string{
	"T":   {"Trader ID / EORI", "Customs trader identification number (e.g., EU EORI, US EIN/CBP ID)."},
	"RA":  {"Regulated Agent", "Aviation security Regulated Agent approval number."},
	"KC":  {"Known Consignor", "Aviation security Known Consignor approval number."},
	"AC":  {"Account Consignor", "Account Consignor security status identifier."},
	"ISS": {"Security Status Issuer", "Country/entity issuing SPX/SCO security clearance."},
	"SM":  {"Screening Method", "Method used to screen cargo (XRY, ETD, EDS, VCK, PHS, K9)."},
	"SD":  {"Security Declaration Date", "Date/time of security screening status issuance."},
	"ST":  {"Security Status", "SPX, SCO, SHR, or NSC screening declaration."},
	"ED":  {"Export Declaration / MRN", "Customs Movement Reference Number (MRN) or AES ITN."},
	"HWB": {"House Waybill Indicator", "Customs house-level filing reference."},
	"M":   {"Movement Reference", "Customs transit or manifest reference."},
	"CT":  {"Contract / Consignor Type", "Customs supplementary party/contact qualifier."},
	"L":   {"Exemption Code", "Customs or security screening exemption code."},
}

// MVTDelayCodes maps standard IATA 2-digit aircraft movement delay codes (01-99).
var MVTDelayCodes = map[string][2]string{
	"01": {"Airline Internal", "Planned schedule recovery / internal airline code."},
	"06": {"No Gate / Stand", "Lack of parking stand or gate at arrival/departure."},
	"11": {"Late Check-in", "Late acceptance of passengers/cargo after deadline."},
	"14": {"Oversales / Booking Error", "Overbooking or load allocation discrepancy."},
	"15": {"Boarding / Discrepancy", "Boarding or final load reconciliation delay."},
	"18": {"Baggage Processing", "Baggage sorting or transfer delay."},
	"21": {"Cargo Documentation", "Missing/incorrect AWB, manifest, or customs paperwork."},
	"22": {"Late Positioning", "Late delivery of cargo/mail to aircraft side."},
	"23": {"Late Acceptance", "Late acceptance of cargo beyond cut-off time."},
	"24": {"Inadequate Packing", "Repacking or ULD re-contouring required."},
	"25": {"Oversales / Cargo Booked", "Cargo capacity exceeded; offload/re-plan required."},
	"26": {"Late Warehouse Prep", "Late build-up of ULDs in cargo terminal."},
	"27": {"Mail Documentation", "Postal documentation/manifest discrepancy."},
	"28": {"Mail Positioning", "Late positioning of mail at aircraft."},
	"31": {"Aircraft Docs / Weight & Balance", "Late loadsheet, NOTOC (DGR), or weight & balance correction."},
	"32": {"Loading / Unloading", "Bulk or ULD loading/offloading slower than planned."},
	"33": {"Loading Equipment", "Lack or failure of main-deck loader / tug / dolly."},
	"34": {"Servicing Equipment", "Lack or failure of GPU, air start, or servicing truck."},
	"35": {"Aircraft Cleaning", "Cabin or cargo hold cleaning delay."},
	"36": {"Fuelling / Defuelling", "Late fuel bowser or hydrant servicing."},
	"37": {"Catering", "Late catering delivery or loading."},
	"38": {"ULD Availability", "Shortage of serviceable ULDs/nets/straps."},
	"39": {"Technical Ramp Equipment", "Ground equipment failure affecting cargo doors/locks."},
	"41": {"Aircraft Defects", "Unscheduled technical defect requiring maintenance release."},
	"42": {"Scheduled Maintenance", "Overrun of scheduled line maintenance check."},
	"43": {"Non-Scheduled Maintenance", "Special inspections or component replacement."},
	"44": {"Spares / AOG Parts", "Awaiting AOG spare parts or MEL check."},
	"46": {"Aircraft Change (Tech)", "Tail swap due to technical issue."},
	"51": {"Damage During Flight", "Bird strike, lightning, or turbulence inspection."},
	"52": {"Damage During Ground Ops", "Cargo loader or tug contact damage inspection."},
	"55": {"EDP / IT System Failure", "DCS, cargo reservation, or customs EDI outage."},
	"61": {"Flight Plan / Dispatch", "Late operational flight plan or route filing."},
	"62": {"Operational Requirements", "Payload/fuel trade-off or ETOPS change."},
	"63": {"Late Crew Boarding", "Flight or cabin crew late arrival."},
	"64": {"Flight Deck Crew Shortage", "Crew duty-time limit (FTL) or illness."},
	"67": {"Cabin Crew Shortage", "Crew rest or sickness."},
	"71": {"Departure Weather", "Low visibility, thunderstorm, or windshear at origin."},
	"72": {"Destination Weather", "Below-minima weather at destination."},
	"73": {"En-Route / Alternate Weather", "Weather avoidance or alternate airport closure."},
	"75": {"De-icing", "Aircraft de-icing queue or fluid holdover."},
	"81": {"ATFM En-Route", "Air traffic flow management slot restriction en route."},
	"83": {"ATFM Destination", "Airport slot or arrival flow restriction at destination."},
	"84": {"Weather at Destination (ATFM)", "ATC weather flow control at destination."},
	"85": {"Mandatory Security", "Security screening, threat, or DG inspection."},
	"86": {"Immigration / Customs", "Customs hold, inspection, or border clearance delay."},
	"87": {"Airport Facilities", "Runway closure, curfew, or congested ramp."},
	"88": {"Restrictions at Destination", "Airport closure or curfew at destination."},
	"89": {"Restrictions at Origin", "Airport curfew or ground stop at origin."},
	"91": {"Load Connection", "Awaiting incoming connecting cargo or passengers."},
	"93": {"Aircraft Rotation", "Late arrival of inbound aircraft from previous sector."},
	"96": {"Operations Control Re-route", "Commercial/ops re-routing or diversion."},
	"97": {"Industrial Action (Own)", "Airline strike or labor action."},
	"98": {"Industrial Action (Third Party)", "Handler, ATC, or airport strike."},
	"99": {"Miscellaneous", "Reason not covered by codes 01-98."},
}

// ICS2VagueDescriptions lists exact stop-words/phrases flagged by EU ICS2 customs validation.
var ICS2VagueDescriptions = []string{
	"accessories",
	"apparel",
	"assorted goods",
	"clothing",
	"consol",
	"consolidated",
	"consolidated cargo",
	"consolidated freight",
	"consolidated goods",
	"consolidation",
	"electronics",
	"fak",
	"freight",
	"freight all kinds",
	"freight of all kinds",
	"general cargo",
	"general freight",
	"general goods",
	"general merchandise",
	"goods",
	"merchandise",
	"misc",
	"miscellaneous",
	"miscellaneous goods",
	"parts",
	"personal effects",
	"samples",
	"spare parts",
	"various",
	"various goods",
	"various items",
}

// Explain searches all offline dictionaries for a code (or AWB string) and returns matching entries.
func Explain(query string) []ExplainEntry {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil
	}
	upper := strings.ToUpper(q)
	var out []ExplainEntry

	// Check if query looks like a full AWB (e.g., 176-12345675 or 17612345675).
	if awb, err := ValidateAWB(q); err == nil {
		desc := "Valid IATA Modulo-7 check digit."
		if !awb.Valid {
			exp, _ := ComputeAWBCheckDigit(awb.Serial)
			desc = "INVALID Modulo-7 check digit; expected '" + string(exp) + "'."
		}
		name := awb.AirlineName
		if name == "" {
			name = "Unknown IATA Airline Prefix"
		}
		out = append(out, ExplainEntry{
			Category:    "AWB",
			Code:        awb.Formatted,
			Name:        name,
			Description: desc,
			Extra: map[string]string{
				"prefix":      awb.Prefix,
				"serial":      awb.Serial,
				"check_digit": awb.CheckDigit,
				"valid":       boolString(awb.Valid),
			},
		})
	}

	if len(upper) == 3 && isAllDigits(upper) {
		if name, ok := AirlinePrefixes[upper]; ok {
			out = append(out, ExplainEntry{
				Category:    "AWB Prefix",
				Code:        upper,
				Name:        name,
				Description: "IATA 3-digit airline accounting prefix for Air Waybill numbers.",
			})
		}
	}
	if v, ok := FSUStatuses[upper]; ok {
		out = append(out, ExplainEntry{
			Category:    "FSU Status",
			Code:        upper,
			Name:        v[0],
			Description: v[1],
		})
	}
	if v, ok := FSUDiscrepancies[upper]; ok {
		out = append(out, ExplainEntry{
			Category:    "FSU Discrepancy",
			Code:        upper,
			Name:        v[0],
			Description: v[1],
		})
	}
	if v, ok := SpecialHandlingCodes[upper]; ok {
		out = append(out, ExplainEntry{
			Category:    "Special Handling Code (SHC)",
			Code:        upper,
			Name:        v[0],
			Description: v[1],
		})
	}
	if v, ok := ULDCodes[upper]; ok {
		out = append(out, ExplainEntry{
			Category:    "ULD Type",
			Code:        upper,
			Name:        v[0],
			Description: v[1],
		})
	}
	if v, ok := OCICodes[upper]; ok {
		out = append(out, ExplainEntry{
			Category:    "OCI Control Code",
			Code:        upper,
			Name:        v[0],
			Description: v[1],
		})
	}
	if len(upper) == 2 && isAllDigits(upper) {
		if v, ok := MVTDelayCodes[upper]; ok {
			out = append(out, ExplainEntry{
				Category:    "MVT Delay Code",
				Code:        upper,
				Name:        v[0],
				Description: v[1],
			})
		}
	}
	// If query is a full ULD serial like AKE12345EK, also explain the 3-letter ULD prefix.
	if len(upper) >= 8 && ValidateULD(upper) {
		if v, ok := ULDCodes[upper[:3]]; ok {
			out = append(out, ExplainEntry{
				Category:    "ULD Type",
				Code:        upper[:3],
				Name:        v[0],
				Description: v[1] + " (matched from ULD ID " + upper + ")",
			})
		}
	}

	slices.SortFunc(out, func(a, b ExplainEntry) int {
		if a.Category != b.Category {
			return strings.Compare(a.Category, b.Category)
		}
		return strings.Compare(a.Code, b.Code)
	})
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
