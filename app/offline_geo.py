"""Offline reverse geocoding via built-in world gazetteer + optional GeoNames cities500 SQLite.

Zero network calls during lookup. Optional GeoNames cities500 dataset (CC BY 4.0) is
downloaded strictly on explicit user trigger, never automatically.
"""

from __future__ import annotations

import datetime as dt
import io
import logging
import math
import os
import sqlite3
import tempfile
import threading
import zipfile
import zoneinfo
from pathlib import Path
from typing import Any

from .installer import GEONAMES_DOWNLOAD_HOSTS, _http_get_bytes

logger = logging.getLogger(__name__)
GEONAMES_CITIES500_URL = "https://download.geonames.org/export/dump/cities500.zip"
GEONAMES_LICENSE = "CC BY 4.0 (GeoNames)"
_MAX_GEONAMES_ZIP_BYTES = 100 * 1024 * 1024
_MAX_GEONAMES_TXT_BYTES = 200 * 1024 * 1024

# Minimal ISO-2 -> Country Name map for GeoNames cities500 parsing.
_ISO2_COUNTRY: dict[str, str] = {
    "AD": "Andorra", "AE": "UAE", "AF": "Afghanistan", "AL": "Albania", "AM": "Armenia",
    "AO": "Angola", "AR": "Argentina", "AT": "Austria", "AU": "Australia", "AZ": "Azerbaijan",
    "BA": "Bosnia and Herzegovina", "BD": "Bangladesh", "BE": "Belgium", "BG": "Bulgaria",
    "BH": "Bahrain", "BR": "Brazil", "BY": "Belarus", "CA": "Canada", "CH": "Switzerland",
    "CL": "Chile", "CN": "China", "CO": "Colombia", "CR": "Costa Rica", "CU": "Cuba",
    "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DK": "Denmark", "DO": "Dominican Republic",
    "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "ES": "Spain",
    "ET": "Ethiopia", "FI": "Finland", "FR": "France", "GB": "United Kingdom", "GE": "Georgia",
    "GH": "Ghana", "GR": "Greece", "HK": "Hong Kong", "HR": "Croatia", "HU": "Hungary",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IN": "India", "IQ": "Iraq",
    "IR": "Iran", "IS": "Iceland", "IT": "Italy", "JO": "Jordan", "JP": "Japan",
    "KE": "Kenya", "KG": "Kyrgyzstan", "KH": "Cambodia", "KP": "North Korea", "KR": "South Korea",
    "KW": "Kuwait", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon", "LI": "Liechtenstein",
    "LK": "Sri Lanka", "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya",
    "MA": "Morocco", "MC": "Monaco", "MD": "Moldova", "ME": "Montenegro", "MK": "North Macedonia",
    "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao", "MT": "Malta", "MX": "Mexico",
    "MY": "Malaysia", "NG": "Nigeria", "NL": "Netherlands", "NO": "Norway", "NP": "Nepal",
    "NZ": "New Zealand", "OM": "Oman", "PA": "Panama", "PE": "Peru", "PH": "Philippines",
    "PK": "Pakistan", "PL": "Poland", "PR": "Puerto Rico", "PT": "Portugal", "PY": "Paraguay",
    "QA": "Qatar", "RO": "Romania", "RS": "Serbia", "RU": "Russia", "SA": "Saudi Arabia",
    "SD": "Sudan", "SE": "Sweden", "SG": "Singapore", "SI": "Slovenia", "SK": "Slovakia",
    "SN": "Senegal", "SY": "Syria", "TH": "Thailand", "TJ": "Tajikistan", "TM": "Turkmenistan",
    "TN": "Tunisia", "TR": "Turkey", "TW": "Taiwan", "TZ": "Tanzania", "UA": "Ukraine",
    "UG": "Uganda", "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan", "VE": "Venezuela",
    "VN": "Vietnam", "YE": "Yemen", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}

# Built-in offline gazetteer: (lat, lon, city, country). Works immediately with zero downloads.
_BUILTIN_CITIES: tuple[tuple[float, float, str, str], ...] = (
    # Central & Western Europe
    (52.5200, 13.4050, "Berlin", "Germany"), (48.1351, 11.5820, "Munich", "Germany"),
    (53.5511, 9.9937, "Hamburg", "Germany"), (50.1109, 8.6821, "Frankfurt", "Germany"),
    (50.9375, 6.9603, "Cologne", "Germany"), (48.7758, 9.1829, "Stuttgart", "Germany"),
    (51.2277, 6.7735, "Düsseldorf", "Germany"), (51.3397, 12.3731, "Leipzig", "Germany"),
    (51.0504, 13.7373, "Dresden", "Germany"), (52.3759, 9.7320, "Hanover", "Germany"),
    (49.4521, 11.0767, "Nuremberg", "Germany"), (50.1466, 7.1683, "Cochem", "Germany"),
    (49.7596, 6.6439, "Trier", "Germany"), (49.9929, 8.2473, "Mainz", "Germany"),
    (47.9990, 7.8421, "Freiburg", "Germany"), (53.0793, 8.8017, "Bremen", "Germany"),
    (48.2082, 16.3738, "Vienna", "Austria"), (48.3069, 14.2858, "Linz", "Austria"),
    (48.2270, 15.3310, "Melk", "Austria"), (48.2044, 15.6256, "St. Pölten", "Austria"),
    (47.8095, 13.0550, "Salzburg", "Austria"), (47.2692, 11.4041, "Innsbruck", "Austria"),
    (47.0707, 15.4395, "Graz", "Austria"), (46.6365, 14.3122, "Klagenfurt", "Austria"),
    (47.3769, 8.5417, "Zurich", "Switzerland"), (46.2044, 6.1432, "Geneva", "Switzerland"),
    (46.9480, 7.4474, "Bern", "Switzerland"), (47.5596, 7.5886, "Basel", "Switzerland"),
    (46.5197, 6.6323, "Lausanne", "Switzerland"), (47.0502, 8.3093, "Lucerne", "Switzerland"),
    (48.8566, 2.3522, "Paris", "France"), (45.7640, 4.8357, "Lyon", "France"),
    (43.2965, 5.3698, "Marseille", "France"), (43.7102, 7.2620, "Nice", "France"),
    (43.6047, 1.4442, "Toulouse", "France"), (44.8378, -0.5792, "Bordeaux", "France"),
    (48.5734, 7.7521, "Strasbourg", "France"), (50.6292, 3.0573, "Lille", "France"),
    (47.2184, -1.5536, "Nantes", "France"), (43.6108, 3.8767, "Montpellier", "France"),
    (52.3676, 4.9041, "Amsterdam", "Netherlands"), (51.9244, 4.4777, "Rotterdam", "Netherlands"),
    (52.0705, 4.3007, "The Hague", "Netherlands"), (52.0907, 5.1214, "Utrecht", "Netherlands"),
    (50.8503, 4.3517, "Brussels", "Belgium"), (51.2194, 4.4025, "Antwerp", "Belgium"),
    (51.0543, 3.7174, "Ghent", "Belgium"), (51.2093, 3.2247, "Bruges", "Belgium"),
    (49.6116, 6.1319, "Luxembourg", "Luxembourg"), (43.7384, 7.4246, "Monaco", "Monaco"),
    (51.5072, -0.1276, "London", "United Kingdom"), (53.4808, -2.2426, "Manchester", "United Kingdom"),
    (52.4862, -1.8904, "Birmingham", "United Kingdom"), (55.9533, -3.1883, "Edinburgh", "United Kingdom"),
    (55.8642, -4.2518, "Glasgow", "United Kingdom"), (51.4545, -2.5879, "Bristol", "United Kingdom"),
    (53.4084, -2.9916, "Liverpool", "United Kingdom"), (51.4816, -3.1791, "Cardiff", "United Kingdom"),
    (54.5973, -5.9301, "Belfast", "United Kingdom"), (53.3498, -6.2603, "Dublin", "Ireland"),
    # Southern Europe
    (41.9028, 12.4964, "Rome", "Italy"), (45.4642, 9.1900, "Milan", "Italy"),
    (40.8518, 14.2681, "Naples", "Italy"), (45.0703, 7.6869, "Turin", "Italy"),
    (43.7696, 11.2558, "Florence", "Italy"), (45.4408, 12.3155, "Venice", "Italy"),
    (44.4949, 11.3426, "Bologna", "Italy"), (44.4056, 8.9463, "Genoa", "Italy"),
    (38.1157, 13.3615, "Palermo", "Italy"), (45.4384, 10.9916, "Verona", "Italy"),
    (40.4168, -3.7038, "Madrid", "Spain"), (41.3874, 2.1686, "Barcelona", "Spain"),
    (39.4699, -0.3763, "Valencia", "Spain"), (37.3891, -5.9845, "Seville", "Spain"),
    (43.2630, -2.9350, "Bilbao", "Spain"), (36.7213, -4.4214, "Málaga", "Spain"),
    (37.1773, -3.5986, "Granada", "Spain"), (38.7223, -9.1393, "Lisbon", "Portugal"),
    (41.1579, -8.6291, "Porto", "Portugal"), (37.9838, 23.7275, "Athens", "Greece"),
    (40.6401, 22.9444, "Thessaloniki", "Greece"), (35.8989, 14.5146, "Valletta", "Malta"),
    # Northern & Eastern Europe
    (59.3293, 18.0686, "Stockholm", "Sweden"), (57.7089, 11.9746, "Gothenburg", "Sweden"),
    (59.9139, 10.7522, "Oslo", "Norway"), (60.3913, 5.3221, "Bergen", "Norway"),
    (55.6761, 12.5683, "Copenhagen", "Denmark"), (60.1699, 24.9384, "Helsinki", "Finland"),
    (64.1466, -21.9426, "Reykjavik", "Iceland"),
    (50.0755, 14.4378, "Prague", "Czechia"), (49.1951, 16.6068, "Brno", "Czechia"),
    (48.1486, 17.1077, "Bratislava", "Slovakia"), (47.4979, 19.0402, "Budapest", "Hungary"),
    (52.2297, 21.0122, "Warsaw", "Poland"), (50.0647, 19.9450, "Krakow", "Poland"),
    (54.3520, 18.6466, "Gdańsk", "Poland"), (51.1079, 17.0385, "Wrocław", "Poland"),
    (52.4064, 16.9252, "Poznań", "Poland"),
    (44.4268, 26.1025, "Bucharest", "Romania"), (42.6977, 23.3219, "Sofia", "Bulgaria"),
    (44.7866, 20.4489, "Belgrade", "Serbia"), (45.8150, 15.9819, "Zagreb", "Croatia"),
    (46.0569, 14.5058, "Ljubljana", "Slovenia"), (43.8563, 18.4131, "Sarajevo", "Bosnia and Herzegovina"),
    (41.3275, 19.8187, "Tirana", "Albania"), (41.9981, 21.4254, "Skopje", "North Macedonia"),
    (59.4370, 24.7536, "Tallinn", "Estonia"), (56.9496, 24.1052, "Riga", "Latvia"),
    (54.6872, 25.2797, "Vilnius", "Lithuania"), (47.0105, 28.8638, "Chișinău", "Moldova"),
    # Russia, Ukraine, Belarus, Caucasus, Central Asia
    (55.7558, 37.6173, "Moscow", "Russia"), (59.9343, 30.3351, "Saint Petersburg", "Russia"),
    (55.7887, 49.1221, "Kazan", "Russia"), (55.0084, 82.9357, "Novosibirsk", "Russia"),
    (56.8389, 60.6057, "Yekaterinburg", "Russia"), (56.3269, 44.0059, "Nizhny Novgorod", "Russia"),
    (53.1959, 50.1002, "Samara", "Russia"), (47.2357, 39.7015, "Rostov-on-Don", "Russia"),
    (43.5855, 39.7231, "Sochi", "Russia"), (45.0355, 38.9753, "Krasnodar", "Russia"),
    (54.7388, 55.9721, "Ufa", "Russia"), (54.7104, 20.4522, "Kaliningrad", "Russia"),
    (56.0153, 92.8932, "Krasnoyarsk", "Russia"), (52.2869, 104.3050, "Irkutsk", "Russia"),
    (43.1155, 131.8855, "Vladivostok", "Russia"), (68.9585, 33.0827, "Murmansk", "Russia"),
    (50.4501, 30.5234, "Kyiv", "Ukraine"), (49.8397, 24.0297, "Lviv", "Ukraine"),
    (46.4825, 30.7233, "Odesa", "Ukraine"), (49.9935, 36.2304, "Kharkiv", "Ukraine"),
    (48.4647, 35.0462, "Dnipro", "Ukraine"), (53.9006, 27.5590, "Minsk", "Belarus"),
    (41.7151, 44.8271, "Tbilisi", "Georgia"), (41.6168, 41.6367, "Batumi", "Georgia"),
    (40.1792, 44.4991, "Yerevan", "Armenia"), (40.4093, 49.8671, "Baku", "Azerbaijan"),
    (41.2995, 69.2401, "Tashkent", "Uzbekistan"), (39.6542, 66.9597, "Samarkand", "Uzbekistan"),
    (39.7747, 64.4286, "Bukhara", "Uzbekistan"), (41.3775, 60.3639, "Khiva", "Uzbekistan"),
    (40.3864, 71.7864, "Fergana", "Uzbekistan"), (40.7821, 72.3442, "Andijan", "Uzbekistan"),
    (40.9983, 71.6726, "Namangan", "Uzbekistan"), (42.4602, 59.6156, "Nukus", "Uzbekistan"),
    (43.2220, 76.8512, "Almaty", "Kazakhstan"), (51.1605, 71.4704, "Astana", "Kazakhstan"),
    (42.3417, 69.5901, "Shymkent", "Kazakhstan"), (43.6532, 51.1975, "Aktau", "Kazakhstan"),
    (42.8746, 74.5698, "Bishkek", "Kyrgyzstan"), (40.5140, 72.8161, "Osh", "Kyrgyzstan"),
    (38.5598, 68.7870, "Dushanbe", "Tajikistan"), (37.9601, 58.3261, "Ashgabat", "Turkmenistan"),
    # Middle East & Turkey
    (41.0082, 28.9784, "Istanbul", "Turkey"), (39.9334, 32.8597, "Ankara", "Turkey"),
    (38.4237, 27.1428, "İzmir", "Turkey"), (36.8969, 30.7133, "Antalya", "Turkey"),
    (38.6431, 34.8289, "Cappadocia", "Turkey"), (25.2048, 55.2708, "Dubai", "UAE"),
    (24.4539, 54.3773, "Abu Dhabi", "UAE"), (25.2854, 51.5310, "Doha", "Qatar"),
    (24.7136, 46.6753, "Riyadh", "Saudi Arabia"), (21.4858, 39.1925, "Jeddah", "Saudi Arabia"),
    (29.3759, 47.9774, "Kuwait City", "Kuwait"), (23.5880, 58.3829, "Muscat", "Oman"),
    (31.9539, 35.9106, "Amman", "Jordan"), (32.0853, 34.7818, "Tel Aviv", "Israel"),
    (31.7683, 35.2137, "Jerusalem", "Israel"), (33.8938, 35.5018, "Beirut", "Lebanon"),
    (33.3152, 44.3661, "Baghdad", "Iraq"), (35.6892, 51.3890, "Tehran", "Iran"),
    # Africa
    (30.0444, 31.2357, "Cairo", "Egypt"), (31.2001, 29.9187, "Alexandria", "Egypt"),
    (33.5731, -7.5898, "Casablanca", "Morocco"), (31.6295, -7.9811, "Marrakesh", "Morocco"),
    (36.7538, 3.0588, "Algiers", "Algeria"), (36.8065, 10.1815, "Tunis", "Tunisia"),
    (6.5244, 3.3792, "Lagos", "Nigeria"), (9.0765, 7.3986, "Abuja", "Nigeria"),
    (-1.2921, 36.8219, "Nairobi", "Kenya"), (9.0320, 38.7469, "Addis Ababa", "Ethiopia"),
    (-6.7924, 39.2083, "Dar es Salaam", "Tanzania"), (-33.9249, 18.4241, "Cape Town", "South Africa"),
    (-26.2041, 28.0473, "Johannesburg", "South Africa"), (-29.8587, 31.0218, "Durban", "South Africa"),
    (14.7167, -17.4677, "Dakar", "Senegal"), (5.6037, -0.1870, "Accra", "Ghana"),
    # East, South & Southeast Asia
    (35.6762, 139.6503, "Tokyo", "Japan"), (34.6937, 135.5023, "Osaka", "Japan"),
    (35.0116, 135.7681, "Kyoto", "Japan"), (35.1815, 136.9066, "Nagoya", "Japan"),
    (43.0618, 141.3545, "Sapporo", "Japan"), (33.5902, 130.4017, "Fukuoka", "Japan"),
    (37.5665, 126.9780, "Seoul", "South Korea"), (35.1796, 129.0756, "Busan", "South Korea"),
    (39.9042, 116.4074, "Beijing", "China"), (31.2304, 121.4737, "Shanghai", "China"),
    (22.3193, 114.1694, "Hong Kong", "Hong Kong"), (22.5431, 114.0579, "Shenzhen", "China"),
    (23.1291, 113.2644, "Guangzhou", "China"), (30.5728, 104.0668, "Chengdu", "China"),
    (34.3416, 108.9398, "Xi'an", "China"), (30.2741, 120.1551, "Hangzhou", "China"),
    (25.0330, 121.5654, "Taipei", "Taiwan"), (1.3521, 103.8198, "Singapore", "Singapore"),
    (13.7563, 100.5018, "Bangkok", "Thailand"), (18.7883, 98.9853, "Chiang Mai", "Thailand"),
    (3.1390, 101.6869, "Kuala Lumpur", "Malaysia"), (-6.2088, 106.8456, "Jakarta", "Indonesia"),
    (-8.6705, 115.2126, "Denpasar (Bali)", "Indonesia"), (14.5995, 120.9842, "Manila", "Philippines"),
    (21.0285, 105.8542, "Hanoi", "Vietnam"), (10.8231, 106.6297, "Ho Chi Minh City", "Vietnam"),
    (28.6139, 77.2090, "New Delhi", "India"), (19.0760, 72.8777, "Mumbai", "India"),
    (12.9716, 77.5946, "Bengaluru", "India"), (22.5726, 88.3639, "Kolkata", "India"),
    (13.0827, 80.2707, "Chennai", "India"), (17.3850, 78.4867, "Hyderabad", "India"),
    (24.8607, 67.0011, "Karachi", "Pakistan"), (31.5204, 74.3587, "Lahore", "Pakistan"),
    (33.6844, 73.0479, "Islamabad", "Pakistan"), (23.8103, 90.4125, "Dhaka", "Bangladesh"),
    (27.7172, 85.3240, "Kathmandu", "Nepal"), (6.9271, 79.8612, "Colombo", "Sri Lanka"),
    # Americas
    (40.7128, -74.0060, "New York", "United States"), (34.0522, -118.2437, "Los Angeles", "United States"),
    (41.8781, -87.6298, "Chicago", "United States"), (29.7604, -95.3698, "Houston", "United States"),
    (33.4484, -112.0740, "Phoenix", "United States"), (39.9526, -75.1652, "Philadelphia", "United States"),
    (37.7749, -122.4194, "San Francisco", "United States"), (47.6062, -122.3321, "Seattle", "United States"),
    (25.7617, -80.1918, "Miami", "United States"), (42.3601, -71.0589, "Boston", "United States"),
    (38.9072, -77.0369, "Washington, D.C.", "United States"), (33.7490, -84.3880, "Atlanta", "United States"),
    (39.7392, -104.9903, "Denver", "United States"), (36.1699, -115.1398, "Las Vegas", "United States"),
    (32.7157, -117.1611, "San Diego", "United States"), (30.2672, -97.7431, "Austin", "United States"),
    (32.7767, -96.7970, "Dallas", "United States"), (21.3069, -157.8583, "Honolulu", "United States"),
    (61.2181, -149.9003, "Anchorage", "United States"), (29.9511, -90.0715, "New Orleans", "United States"),
    (43.6532, -79.3832, "Toronto", "Canada"), (45.5017, -73.5673, "Montreal", "Canada"),
    (49.2827, -123.1207, "Vancouver", "Canada"), (51.0447, -114.0719, "Calgary", "Canada"),
    (45.4215, -75.6972, "Ottawa", "Canada"), (19.4326, -99.1332, "Mexico City", "Mexico"),
    (20.6597, -103.3496, "Guadalajara", "Mexico"), (25.6866, -100.3161, "Monterrey", "Mexico"),
    (21.1619, -86.8515, "Cancún", "Mexico"), (23.1136, -82.3666, "Havana", "Cuba"),
    (4.7110, -74.0721, "Bogotá", "Colombia"), (-12.0464, -77.0428, "Lima", "Peru"),
    (-33.4489, -70.6693, "Santiago", "Chile"), (-34.6037, -58.3816, "Buenos Aires", "Argentina"),
    (-34.9011, -56.1645, "Montevideo", "Uruguay"), (-23.5505, -46.6333, "São Paulo", "Brazil"),
    (-22.9068, -43.1729, "Rio de Janeiro", "Brazil"), (-15.7975, -47.8919, "Brasília", "Brazil"),
    (8.9824, -79.5199, "Panama City", "Panama"), (9.9281, -84.0907, "San José", "Costa Rica"),
    # Oceania
    (-33.8688, 151.2093, "Sydney", "Australia"), (-37.8136, 144.9631, "Melbourne", "Australia"),
    (-27.4705, 153.0260, "Brisbane", "Australia"), (-31.9505, 115.8605, "Perth", "Australia"),
    (-36.8485, 174.7633, "Auckland", "New Zealand"), (-41.2865, 174.7762, "Wellington", "New Zealand"),
    (-43.5321, 172.6362, "Christchurch", "New Zealand"),
)

_DB_LOCK = threading.Lock()
_DB_CONN_CACHE: dict[str, tuple[tuple[int, int], sqlite3.Connection]] = {}
_DB_HAS_TZ_CACHE: dict[str, bool] = {}
_STATUS_COUNT_CACHE: dict[str, tuple[tuple[int, int], int]] = {}

_COUNTRY_DEFAULT_TZ: dict[str, str] = {
    "Germany": "Europe/Berlin",
    "Austria": "Europe/Vienna",
    "Switzerland": "Europe/Zurich",
    "France": "Europe/Paris",
    "Netherlands": "Europe/Amsterdam",
    "Belgium": "Europe/Brussels",
    "Luxembourg": "Europe/Luxembourg",
    "Monaco": "Europe/Monaco",
    "United Kingdom": "Europe/London",
    "Ireland": "Europe/Dublin",
    "Italy": "Europe/Rome",
    "Spain": "Europe/Madrid",
    "Portugal": "Europe/Lisbon",
    "Greece": "Europe/Athens",
    "Malta": "Europe/Malta",
    "Sweden": "Europe/Stockholm",
    "Norway": "Europe/Oslo",
    "Denmark": "Europe/Copenhagen",
    "Finland": "Europe/Helsinki",
    "Iceland": "Atlantic/Reykjavik",
    "Czechia": "Europe/Prague",
    "Slovakia": "Europe/Bratislava",
    "Hungary": "Europe/Budapest",
    "Poland": "Europe/Warsaw",
    "Romania": "Europe/Bucharest",
    "Bulgaria": "Europe/Sofia",
    "Serbia": "Europe/Belgrade",
    "Croatia": "Europe/Zagreb",
    "Slovenia": "Europe/Ljubljana",
    "Bosnia and Herzegovina": "Europe/Sarajevo",
    "Albania": "Europe/Tirane",
    "North Macedonia": "Europe/Skopje",
    "Estonia": "Europe/Tallinn",
    "Latvia": "Europe/Riga",
    "Lithuania": "Europe/Vilnius",
    "Moldova": "Europe/Chisinau",
    "Ukraine": "Europe/Kyiv",
    "Belarus": "Europe/Minsk",
    "Georgia": "Asia/Tbilisi",
    "Armenia": "Asia/Yerevan",
    "Azerbaijan": "Asia/Baku",
    "Uzbekistan": "Asia/Tashkent",
    "Kyrgyzstan": "Asia/Bishkek",
    "Tajikistan": "Asia/Dushanbe",
    "Turkmenistan": "Asia/Ashgabat",
    "Turkey": "Europe/Istanbul",
    "UAE": "Asia/Dubai",
    "Qatar": "Asia/Qatar",
    "Saudi Arabia": "Asia/Riyadh",
    "Kuwait": "Asia/Kuwait",
    "Oman": "Asia/Muscat",
    "Jordan": "Asia/Amman",
    "Israel": "Asia/Jerusalem",
    "Lebanon": "Asia/Beirut",
    "Iraq": "Asia/Baghdad",
    "Iran": "Asia/Tehran",
    "Egypt": "Africa/Cairo",
    "Morocco": "Africa/Casablanca",
    "Algeria": "Africa/Algiers",
    "Tunisia": "Africa/Tunis",
    "Nigeria": "Africa/Lagos",
    "Kenya": "Africa/Nairobi",
    "Ethiopia": "Africa/Addis_Ababa",
    "Tanzania": "Africa/Dar_es_Salaam",
    "South Africa": "Africa/Johannesburg",
    "Senegal": "Africa/Dakar",
    "Ghana": "Africa/Accra",
    "Japan": "Asia/Tokyo",
    "South Korea": "Asia/Seoul",
    "China": "Asia/Shanghai",
    "Hong Kong": "Asia/Hong_Kong",
    "Taiwan": "Asia/Taipei",
    "Singapore": "Asia/Singapore",
    "Thailand": "Asia/Bangkok",
    "Malaysia": "Asia/Kuala_Lumpur",
    "Philippines": "Asia/Manila",
    "Vietnam": "Asia/Ho_Chi_Minh",
    "India": "Asia/Kolkata",
    "Pakistan": "Asia/Karachi",
    "Bangladesh": "Asia/Dhaka",
    "Nepal": "Asia/Kathmandu",
    "Sri Lanka": "Asia/Colombo",
    "Cuba": "America/Havana",
    "Colombia": "America/Bogota",
    "Peru": "America/Lima",
    "Chile": "America/Santiago",
    "Argentina": "America/Argentina/Buenos_Aires",
    "Uruguay": "America/Montevideo",
    "Panama": "America/Panama",
    "Costa Rica": "America/Costa_Rica",
    "New Zealand": "Pacific/Auckland",
    "Russia": "Europe/Moscow",
    "Kazakhstan": "Asia/Almaty",
    "Indonesia": "Asia/Jakarta",
    "Australia": "Australia/Sydney",
    "United States": "America/New_York",
    "Canada": "America/Toronto",
    "Mexico": "America/Mexico_City",
    "Brazil": "America/Sao_Paulo",
}

_CITY_TZ_OVERRIDES: dict[str, str] = {
    # Russia
    "Kaliningrad": "Europe/Kaliningrad",
    "Moscow": "Europe/Moscow",
    "Saint Petersburg": "Europe/Moscow",
    "Kazan": "Europe/Moscow",
    "Nizhny Novgorod": "Europe/Moscow",
    "Rostov-on-Don": "Europe/Moscow",
    "Sochi": "Europe/Moscow",
    "Krasnodar": "Europe/Moscow",
    "Murmansk": "Europe/Moscow",
    "Samara": "Europe/Samara",
    "Yekaterinburg": "Asia/Yekaterinburg",
    "Ufa": "Asia/Yekaterinburg",
    "Novosibirsk": "Asia/Novosibirsk",
    "Krasnoyarsk": "Asia/Krasnoyarsk",
    "Irkutsk": "Asia/Irkutsk",
    "Vladivostok": "Asia/Vladivostok",
    # Kazakhstan
    "Aktau": "Asia/Aqtau",
    "Almaty": "Asia/Almaty",
    "Astana": "Asia/Almaty",
    "Shymkent": "Asia/Almaty",
    # Indonesia
    "Jakarta": "Asia/Jakarta",
    "Denpasar (Bali)": "Asia/Makassar",
    # United States
    "New York": "America/New_York",
    "Philadelphia": "America/New_York",
    "Miami": "America/New_York",
    "Boston": "America/New_York",
    "Washington, D.C.": "America/New_York",
    "Atlanta": "America/New_York",
    "Chicago": "America/Chicago",
    "Houston": "America/Chicago",
    "Austin": "America/Chicago",
    "Dallas": "America/Chicago",
    "New Orleans": "America/Chicago",
    "Denver": "America/Denver",
    "Phoenix": "America/Phoenix",
    "Los Angeles": "America/Los_Angeles",
    "San Francisco": "America/Los_Angeles",
    "Seattle": "America/Los_Angeles",
    "Las Vegas": "America/Los_Angeles",
    "San Diego": "America/Los_Angeles",
    "Anchorage": "America/Anchorage",
    "Honolulu": "Pacific/Honolulu",
    # Canada
    "Toronto": "America/Toronto",
    "Montreal": "America/Toronto",
    "Ottawa": "America/Toronto",
    "Calgary": "America/Edmonton",
    "Vancouver": "America/Vancouver",
    # Mexico
    "Mexico City": "America/Mexico_City",
    "Guadalajara": "America/Mexico_City",
    "Monterrey": "America/Monterrey",
    "Cancún": "America/Cancun",
    # Brazil
    "São Paulo": "America/Sao_Paulo",
    "Rio de Janeiro": "America/Sao_Paulo",
    "Brasília": "America/Sao_Paulo",
    # Australia
    "Sydney": "Australia/Sydney",
    "Melbourne": "Australia/Melbourne",
    "Brisbane": "Australia/Brisbane",
    "Perth": "Australia/Perth",
}

# Pure-Python fallback (std_offset_hours, dst_rule) used when OS/Python lacks tzdata (e.g. Windows).
_IANA_TZ_RULES: dict[str, tuple[float, str]] = {
    "UTC": (0.0, "none"),
    "Atlantic/Reykjavik": (0.0, "none"),
    "Europe/London": (0.0, "eu"),
    "Europe/Dublin": (0.0, "eu"),
    "Europe/Lisbon": (0.0, "eu"),
    "Europe/Berlin": (1.0, "eu"),
    "Europe/Vienna": (1.0, "eu"),
    "Europe/Zurich": (1.0, "eu"),
    "Europe/Paris": (1.0, "eu"),
    "Europe/Amsterdam": (1.0, "eu"),
    "Europe/Brussels": (1.0, "eu"),
    "Europe/Luxembourg": (1.0, "eu"),
    "Europe/Monaco": (1.0, "eu"),
    "Europe/Rome": (1.0, "eu"),
    "Europe/Madrid": (1.0, "eu"),
    "Europe/Malta": (1.0, "eu"),
    "Europe/Stockholm": (1.0, "eu"),
    "Europe/Oslo": (1.0, "eu"),
    "Europe/Copenhagen": (1.0, "eu"),
    "Europe/Prague": (1.0, "eu"),
    "Europe/Bratislava": (1.0, "eu"),
    "Europe/Budapest": (1.0, "eu"),
    "Europe/Warsaw": (1.0, "eu"),
    "Europe/Belgrade": (1.0, "eu"),
    "Europe/Zagreb": (1.0, "eu"),
    "Europe/Ljubljana": (1.0, "eu"),
    "Europe/Sarajevo": (1.0, "eu"),
    "Europe/Tirane": (1.0, "eu"),
    "Europe/Skopje": (1.0, "eu"),
    "Europe/Athens": (2.0, "eu"),
    "Europe/Helsinki": (2.0, "eu"),
    "Europe/Bucharest": (2.0, "eu"),
    "Europe/Sofia": (2.0, "eu"),
    "Europe/Tallinn": (2.0, "eu"),
    "Europe/Riga": (2.0, "eu"),
    "Europe/Vilnius": (2.0, "eu"),
    "Europe/Chisinau": (2.0, "eu"),
    "Europe/Kyiv": (2.0, "eu"),
    "Europe/Kaliningrad": (2.0, "none"),
    "Europe/Moscow": (3.0, "none"),
    "Europe/Minsk": (3.0, "none"),
    "Europe/Istanbul": (3.0, "none"),
    "Europe/Samara": (4.0, "none"),
    "Asia/Tbilisi": (4.0, "none"),
    "Asia/Yerevan": (4.0, "none"),
    "Asia/Baku": (4.0, "none"),
    "Asia/Dubai": (4.0, "none"),
    "Asia/Muscat": (4.0, "none"),
    "Asia/Qatar": (3.0, "none"),
    "Asia/Riyadh": (3.0, "none"),
    "Asia/Kuwait": (3.0, "none"),
    "Asia/Amman": (3.0, "none"),
    "Asia/Baghdad": (3.0, "none"),
    "Asia/Beirut": (2.0, "eu"),
    "Asia/Jerusalem": (2.0, "il"),
    "Asia/Tehran": (3.5, "none"),
    "Asia/Tashkent": (5.0, "none"),
    "Asia/Almaty": (5.0, "none"),
    "Asia/Aqtau": (5.0, "none"),
    "Asia/Yekaterinburg": (5.0, "none"),
    "Asia/Karachi": (5.0, "none"),
    "Asia/Ashgabat": (5.0, "none"),
    "Asia/Dushanbe": (5.0, "none"),
    "Asia/Kolkata": (5.5, "none"),
    "Asia/Colombo": (5.5, "none"),
    "Asia/Kathmandu": (5.75, "none"),
    "Asia/Bishkek": (6.0, "none"),
    "Asia/Dhaka": (6.0, "none"),
    "Asia/Bangkok": (7.0, "none"),
    "Asia/Ho_Chi_Minh": (7.0, "none"),
    "Asia/Jakarta": (7.0, "none"),
    "Asia/Novosibirsk": (7.0, "none"),
    "Asia/Krasnoyarsk": (7.0, "none"),
    "Asia/Shanghai": (8.0, "none"),
    "Asia/Hong_Kong": (8.0, "none"),
    "Asia/Taipei": (8.0, "none"),
    "Asia/Singapore": (8.0, "none"),
    "Asia/Kuala_Lumpur": (8.0, "none"),
    "Asia/Manila": (8.0, "none"),
    "Asia/Makassar": (8.0, "none"),
    "Asia/Irkutsk": (8.0, "none"),
    "Australia/Perth": (8.0, "none"),
    "Asia/Tokyo": (9.0, "none"),
    "Asia/Seoul": (9.0, "none"),
    "Asia/Vladivostok": (10.0, "none"),
    "Australia/Brisbane": (10.0, "none"),
    "Australia/Sydney": (10.0, "au_s"),
    "Australia/Melbourne": (10.0, "au_s"),
    "Pacific/Auckland": (12.0, "nz"),
    "Africa/Cairo": (2.0, "eg"),
    "Africa/Casablanca": (1.0, "none"),
    "Africa/Algiers": (1.0, "none"),
    "Africa/Tunis": (1.0, "none"),
    "Africa/Lagos": (1.0, "none"),
    "Africa/Accra": (0.0, "none"),
    "Africa/Dakar": (0.0, "none"),
    "Africa/Johannesburg": (2.0, "none"),
    "Africa/Nairobi": (3.0, "none"),
    "Africa/Addis_Ababa": (3.0, "none"),
    "Africa/Dar_es_Salaam": (3.0, "none"),
    "America/New_York": (-5.0, "us"),
    "America/Toronto": (-5.0, "us"),
    "America/Havana": (-5.0, "cu"),
    "America/Bogota": (-5.0, "none"),
    "America/Lima": (-5.0, "none"),
    "America/Panama": (-5.0, "none"),
    "America/Cancun": (-5.0, "none"),
    "America/Chicago": (-6.0, "us"),
    "America/Mexico_City": (-6.0, "none"),
    "America/Monterrey": (-6.0, "none"),
    "America/Costa_Rica": (-6.0, "none"),
    "America/Denver": (-7.0, "us"),
    "America/Edmonton": (-7.0, "us"),
    "America/Phoenix": (-7.0, "none"),
    "America/Los_Angeles": (-8.0, "us"),
    "America/Vancouver": (-8.0, "us"),
    "America/Anchorage": (-9.0, "us"),
    "Pacific/Honolulu": (-10.0, "none"),
    "America/Santiago": (-4.0, "cl"),
    "America/Argentina/Buenos_Aires": (-3.0, "none"),
    "America/Montevideo": (-3.0, "none"),
    "America/Sao_Paulo": (-3.0, "none"),
}


def _nth_weekday(year: int, month: int, weekday: int, n: int) -> dt.date:
    """Return the n-th (1-based) weekday (Mon=0..Sun=6) of a month."""
    d = dt.date(year, month, 1)
    delta = (weekday - d.weekday()) % 7
    return d + dt.timedelta(days=delta + 7 * (n - 1))


def _last_weekday(year: int, month: int, weekday: int) -> dt.date:
    """Return the last weekday (Mon=0..Sun=6) of a month."""
    next_m = dt.date(year + (1 if month == 12 else 0), 1 if month == 12 else month + 1, 1)
    last_day = next_m - dt.timedelta(days=1)
    delta = (last_day.weekday() - weekday) % 7
    return last_day - dt.timedelta(days=delta)


def _is_dst_active(rule: str, ref_date: dt.date) -> bool:
    y = ref_date.year
    if rule == "eu":
        return _last_weekday(y, 3, 6) <= ref_date < _last_weekday(y, 10, 6)
    if rule in ("us", "cu"):
        return _nth_weekday(y, 3, 6, 2) <= ref_date < _nth_weekday(y, 11, 6, 1)
    if rule == "au_s":
        return ref_date >= _nth_weekday(y, 10, 6, 1) or ref_date < _nth_weekday(y, 4, 6, 1)
    if rule == "nz":
        return ref_date >= _last_weekday(y, 9, 6) or ref_date < _nth_weekday(y, 4, 6, 1)
    if rule == "cl":
        return ref_date >= _nth_weekday(y, 9, 5, 1) or ref_date < _nth_weekday(y, 4, 5, 1)
    if rule == "il":
        # Israel DST: Friday before last Sunday of March through last Sunday of October.
        start = _last_weekday(y, 3, 6) - dt.timedelta(days=2)
        end = _last_weekday(y, 10, 6)
        return start <= ref_date < end
    if rule == "eg":
        return _last_weekday(y, 4, 4) <= ref_date < _last_weekday(y, 10, 3)
    return False


def iana_offset_hours(tz_name: str, ref_date: dt.date) -> float | None:
    """Resolve UTC offset hours for an IANA timezone on ref_date (DST-aware)."""
    name = str(tz_name or "").strip()
    if not name:
        return None
    try:
        zi = zoneinfo.ZoneInfo(name)
        off = dt.datetime(ref_date.year, ref_date.month, ref_date.day, 12, 0, tzinfo=zi).utcoffset()
        if off is not None:
            return round(off.total_seconds() / 3600.0, 2)
    except (zoneinfo.ZoneInfoNotFoundError, KeyError, ValueError, OSError) as exc:
        logger.debug("ZoneInfo lookup failed for %s, falling back to static rules: %s", name, exc)
    rule = _IANA_TZ_RULES.get(name)
    if rule is None:
        return None
    std_off, dst_rule = rule
    return std_off + (1.0 if _is_dst_active(dst_rule, ref_date) else 0.0)


def _sqlite_ro_uri(db_path: Path) -> str:
    return f"{db_path.resolve().as_uri()}?mode=ro"


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2.0 * r * math.asin(min(1.0, math.sqrt(a)))


def geonames_db_path(data_dir: Path) -> Path:
    return Path(data_dir) / "tools" / "geonames" / "cities500.sqlite"


def detect_geonames_status(data_dir: Path) -> dict[str, Any]:
    """Report offline reverse-geocoder status without network requests or auto-downloads."""
    db_path = geonames_db_path(data_dir)
    installed = db_path.is_file()
    city_count = 0
    db_size_mb = 0.0
    if installed:
        try:
            st = db_path.stat()
            sig = (st.st_mtime_ns, st.st_size)
            db_size_mb = round(st.st_size / 1e6, 2)
            key = str(db_path.resolve())
            with _DB_LOCK:
                cached = _STATUS_COUNT_CACHE.get(key)
            if cached and cached[0] == sig:
                city_count = cached[1]
            else:
                conn = sqlite3.connect(_sqlite_ro_uri(db_path), uri=True, timeout=3.0)
                try:
                    row = conn.execute("SELECT COUNT(*) FROM cities").fetchone()
                    city_count = int(row[0]) if row else 0
                finally:
                    conn.close()
                with _DB_LOCK:
                    _STATUS_COUNT_CACHE[key] = (sig, city_count)
        except Exception:
            installed = False
            city_count = 0
    return {
        "installed": installed,
        "city_count": city_count,
        "builtin_count": len(_BUILTIN_CITIES),
        "db_size_mb": db_size_mb,
        "db_path": str(db_path),
        "source_url": GEONAMES_CITIES500_URL,
        "license": GEONAMES_LICENSE,
    }


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    if info.file_size > max_bytes:
        raise RuntimeError(f"GeoNames member {info.filename} exceeds uncompressed size limit ({max_bytes // (1024 * 1024)} MB).")
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as src:
        while True:
            chunk = src.read(65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(f"GeoNames member {info.filename} exceeded uncompressed size limit while reading.")
            chunks.append(chunk)
    return b"".join(chunks)


def install_geonames_cities500(data_dir: Path, *, timeout: float = 120.0) -> dict[str, Any]:
    """Explicit user-triggered download of GeoNames cities500.zip -> local SQLite DB."""
    db_path = geonames_db_path(data_dir)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    raw_zip = _http_get_bytes(
        GEONAMES_CITIES500_URL,
        headers={"User-Agent": "OSINT-Local-GeoPhoto/1.0"},
        timeout=max(10, int(timeout)),
        max_bytes=_MAX_GEONAMES_ZIP_BYTES,
        allowed_hosts=GEONAMES_DOWNLOAD_HOSTS,
    )
    if not raw_zip or not raw_zip.startswith(b"PK"):
        raise RuntimeError("Downloaded GeoNames archive is empty or not a valid ZIP file.")
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        for zi in zf.infolist():
            norm_name = zi.filename.replace("\\", "/")
            if not norm_name or "\x00" in zi.filename or os.path.isabs(zi.filename) or norm_name.startswith("/"):
                raise RuntimeError(f"Unsafe path inside GeoNames archive: {zi.filename}")
            if ".." in [p for p in norm_name.split("/") if p not in ("", ".")]:
                raise RuntimeError(f"Path traversal blocked inside GeoNames archive: {zi.filename}")
            unix_mode = (zi.external_attr >> 16) & 0o170000
            if unix_mode != 0 and unix_mode not in (0o100000, 0o040000):
                raise RuntimeError(f"Refusing unsafe entry inside GeoNames archive: {zi.filename}")
            if zi.compress_size == 0 and zi.file_size > 0:
                raise RuntimeError(f"Suspicious compression metadata inside GeoNames archive: {zi.filename}")
            if zi.file_size >= 1_048_576 and zi.compress_size > 0 and (zi.file_size / zi.compress_size) > 100:
                raise RuntimeError(f"GeoNames archive entry exceeds 100:1 compression ratio: {zi.filename}")
        txt_info = next(
            (
                zi for zi in zf.infolist()
                if not zi.is_dir()
                and Path(zi.filename.replace("\\", "/")).name == "cities500.txt"
            ),
            None,
        )
        if txt_info is None:
            raise RuntimeError("GeoNames archive did not contain cities500.txt.")
        raw_txt = _read_zip_member_bounded(zf, txt_info, _MAX_GEONAMES_TXT_BYTES).decode("utf-8", errors="replace")

    fd, tmp_name = tempfile.mkstemp(prefix="cities500-", suffix=".sqlite", dir=str(db_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    count = 0
    try:
        conn = sqlite3.connect(str(tmp_path))
        try:
            conn.execute("PRAGMA journal_mode=OFF")
            conn.execute("PRAGMA synchronous=OFF")
            conn.execute(
                "CREATE TABLE cities (name TEXT NOT NULL, country TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, population INTEGER NOT NULL, timezone TEXT NOT NULL DEFAULT '')"
            )
            batch: list[tuple[str, str, float, float, int, str]] = []
            for line in raw_txt.splitlines():
                cols = line.split("\t")
                if len(cols) < 15:
                    continue
                name = cols[1].strip() or cols[2].strip()
                try:
                    lat = float(cols[4])
                    lon = float(cols[5])
                    pop = int(cols[14]) if cols[14].isdigit() else 0
                except ValueError:
                    continue
                if not (math.isfinite(lat) and math.isfinite(lon) and -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
                    continue
                cc = cols[8].strip().upper()
                country = _ISO2_COUNTRY.get(cc, cc)
                tz = cols[17].strip() if len(cols) > 17 else ""
                batch.append((name, country, lat, lon, pop, tz))
                if len(batch) >= 5000:
                    conn.executemany("INSERT INTO cities(name, country, lat, lon, population, timezone) VALUES(?, ?, ?, ?, ?, ?)", batch)
                    count += len(batch)
                    batch.clear()
            if batch:
                conn.executemany("INSERT INTO cities(name, country, lat, lon, population, timezone) VALUES(?, ?, ?, ?, ?, ?)", batch)
                count += len(batch)
            if count <= 0:
                raise RuntimeError("GeoNames archive contained no valid city records.")
            conn.execute("CREATE INDEX idx_cities_lat_lon ON cities(lat, lon)")
            conn.commit()
        finally:
            conn.close()
        # Evict and close any cached read-only handle BEFORE os.replace() (required on Windows).
        key = str(db_path.resolve())
        with _DB_LOCK:
            _STATUS_COUNT_CACHE.pop(key, None)
            _DB_HAS_TZ_CACHE.pop(key, None)
            old = _DB_CONN_CACHE.pop(key, None)
            if old:
                try:
                    old[1].close()
                except Exception:
                    pass
            os.replace(tmp_path, db_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    return {"installed": True, "city_count": count, "db_size_mb": round(db_path.stat().st_size / 1e6, 2)}


def close_geonames_cache() -> None:
    """Close any cached read-only GeoNames SQLite handles (needed before deleting data/tools/geonames on Windows)."""
    with _DB_LOCK:
        for _key, (_sig, conn) in list(_DB_CONN_CACHE.items()):
            try:
                conn.close()
            except Exception:
                pass
        _DB_CONN_CACHE.clear()
        _DB_HAS_TZ_CACHE.clear()
        _STATUS_COUNT_CACHE.clear()


def _query_geonames_sqlite_with_tz(db_path: Path, lat: float, lon: float) -> tuple[float, str, str, str] | None:
    resolved = db_path.resolve()
    key = str(resolved)
    try:
        st = resolved.stat()
        sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        return None
    with _DB_LOCK:
        cached = _DB_CONN_CACHE.get(key)
        if cached and cached[0] == sig:
            conn = cached[1]
            has_tz = _DB_HAS_TZ_CACHE.get(key, False)
        else:
            if cached:
                try:
                    cached[1].close()
                except Exception:
                    pass
            new_conn: sqlite3.Connection | None = None
            try:
                new_conn = sqlite3.connect(_sqlite_ro_uri(resolved), uri=True, check_same_thread=False, timeout=3.0)
                cols = new_conn.execute("PRAGMA table_info(cities)").fetchall()
                has_tz = any(str(c[1]).lower() == "timezone" for c in cols)
            except Exception:
                if new_conn is not None:
                    try:
                        new_conn.close()
                    except Exception:
                        pass
                _DB_CONN_CACHE.pop(key, None)
                _DB_HAS_TZ_CACHE.pop(key, None)
                return None
            conn = new_conn
            _DB_CONN_CACHE[key] = (sig, conn)
            _DB_HAS_TZ_CACHE[key] = has_tz

        select_cols = "name, country, lat, lon, population, timezone" if has_tz else "name, country, lat, lon, population, ''"
        best: tuple[float, str, str, str] | None = None
        for span in (1.5, 5.0):
            lon_min, lon_max = lon - span, lon + span
            lat_min, lat_max = max(-90.0, lat - span), min(90.0, lat + span)
            try:
                if lon_min < -180.0 or lon_max > 180.0:
                    rows = conn.execute(
                        f"SELECT {select_cols} FROM cities WHERE lat BETWEEN ? AND ? AND (lon >= ? OR lon <= ?)",  # nosec B608
                        (lat_min, lat_max, (lon_min + 360.0) if lon_min < -180.0 else lon_min, (lon_max - 360.0) if lon_max > 180.0 else lon_max),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        f"SELECT {select_cols} FROM cities WHERE lat BETWEEN ? AND ? AND lon BETWEEN ? AND ?",  # nosec B608
                        (lat_min, lat_max, lon_min, lon_max),
                    ).fetchall()
            except Exception:
                _DB_CONN_CACHE.pop(key, None)
                _DB_HAS_TZ_CACHE.pop(key, None)
                try:
                    conn.close()
                except Exception:
                    pass
                return None
            if not rows:
                continue
            for name, country, clat, clon, _pop, tz in rows:
                d = _haversine_km(lat, lon, float(clat), float(clon))
                if best is None or d < best[0]:
                    best = (d, str(name), str(country), str(tz or "").strip())
            if best is not None:
                break
        return best


def _query_geonames_sqlite(db_path: Path, lat: float, lon: float) -> tuple[float, str, str] | None:
    hit = _query_geonames_sqlite_with_tz(db_path, lat, lon)
    if hit is None:
        return None
    return (hit[0], hit[1], hit[2])


def lookup_timezone_offline(lat: float, lon: float, data_dir: Path | None = None) -> str:
    """Return nearest offline IANA timezone name within 500 km, or '' if unknown."""
    if isinstance(lat, bool) or isinstance(lon, bool):
        return ""
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError):
        return ""
    if not (math.isfinite(lat_f) and math.isfinite(lon_f) and -90.0 <= lat_f <= 90.0 and -180.0 <= lon_f <= 180.0):
        return ""

    if data_dir is not None:
        db_path = geonames_db_path(data_dir)
        if db_path.is_file():
            hit = _query_geonames_sqlite_with_tz(db_path, lat_f, lon_f)
            if hit is not None and hit[0] <= 500.0 and hit[3]:
                return hit[3]

    best: tuple[float, str, str] | None = None
    for clat, clon, city, country in _BUILTIN_CITIES:
        d = _haversine_km(lat_f, lon_f, clat, clon)
        if best is None or d < best[0]:
            best = (d, city, country)
    if best is None or best[0] > 500.0:
        return ""
    return _CITY_TZ_OVERRIDES.get(best[1]) or _COUNTRY_DEFAULT_TZ.get(best[2], "")


def resolve_tz_offset_hours(
    lat: float,
    lon: float,
    ref_date: dt.date,
    data_dir: Path | None = None,
) -> tuple[float, str, str]:
    """Return (offset_hours, tz_name, source) using offline IANA/DST lookup or longitude fallback."""
    tz_name = lookup_timezone_offline(lat, lon, data_dir=data_dir)
    if tz_name:
        off = iana_offset_hours(tz_name, ref_date)
        if off is not None:
            return (off, tz_name, "iana")
    return (round(float(lon) / 15.0 * 2) / 2.0, "", "longitude")


def reverse_geocode_offline(lat: float, lon: float, data_dir: Path | None = None) -> str:
    """Return human-readable 'City, Country (offline)' using GeoNames SQLite or built-in gazetteer."""
    if isinstance(lat, bool) or isinstance(lon, bool):
        return ""
    try:
        lat_f, lon_f = float(lat), float(lon)
    except (TypeError, ValueError):
        return ""
    if not (math.isfinite(lat_f) and math.isfinite(lon_f) and -90.0 <= lat_f <= 90.0 and -180.0 <= lon_f <= 180.0):
        return ""

    best: tuple[float, str, str] | None = None
    if data_dir is not None:
        db_path = geonames_db_path(data_dir)
        if db_path.is_file():
            best = _query_geonames_sqlite(db_path, lat_f, lon_f)

    if best is None:
        for clat, clon, city, country in _BUILTIN_CITIES:
            d = _haversine_km(lat_f, lon_f, clat, clon)
            if best is None or d < best[0]:
                best = (d, city, country)

    if best is None:
        return ""
    dist_km, city, country = best
    if dist_km <= 15.0:
        return f"{city}, {country} (offline)"
    if dist_km <= 150.0:
        return f"~{dist_km:.0f} km from {city}, {country} (offline)"
    if dist_km <= 500.0:
        return f"~{dist_km:.0f} km from {city}, {country} region (offline)"
    return ""
