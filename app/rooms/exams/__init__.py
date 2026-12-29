"""The test rooms, one for each practice room and in the same order. Students see one only if their class code names it."""
from . import campusvoice, festpass, file_kiosk, old_mooring, print_room, sealed_tender, second_case, twin_clinics, vinyl_vault, ward_records

EXAMS = [x.ROOM for x in (sealed_tender, ward_records, festpass, print_room, vinyl_vault, campusvoice, file_kiosk, twin_clinics, old_mooring, second_case)]
