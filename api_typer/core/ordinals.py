"""Ordinal -> name tables for DLLs that are commonly imported by ordinal.

``GetProcAddress(module, (LPCSTR)115)`` resolves export number 115; for the
DLLs below the number is turned into a name.

Provenance: the export directories of the 32-bit (SysWOW64) and 64-bit
(System32) copies of each DLL on Windows 10.0.26300, cross-checked against the
ordinal metadata of Binary Ninja's bundled x86 and x86_64 type libraries.  Only
ordinals on which all available sources agree are listed.  For ``ws2_32`` the
table is further restricted to the Windows Sockets 1.1 ordinals (1-23, 51-57,
101-116, 151, 500), which are fixed for binary compatibility; ws2_32's other
ordinals differ between builds and architectures.  Note that ``wsock32`` and
``ws2_32`` differ at ordinals 10-12.

``shell32``, ``shlwapi`` and ``comctl32`` export many functions by ordinal
only.  Their tables hold the *named* exports of the explicitly numbered
ranges (shell32 below 255 and 614-999, shlwapi below 500, comctl32 up to 17
and 100-999) on which the 32- and 64-bit DLLs agree; the alphabetical,
linker-assigned ranges are left out because their numbers change between
builds (shell32 255-613, shlwapi from 500, comctl32 18-99), and exports
that have no name at all cannot be listed.  Further tables (MFC and Visual
Basic runtimes, ordinal-only private exports) can be supplied by the user,
see :func:`parse_ordinal_file`.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Mapping, Optional

from .errors import LimitError, ParseError
from .normalizer import c_identifier, canonical_module, is_plausible_api_name

__all__ = [
    "KNOWN_ORDINALS",
    "MAX_ORDINAL",
    "lookup_ordinal",
    "ordinal_placeholder",
    "parse_ordinal_file",
    "parse_ordinal_table",
]

MAX_ORDINAL = 0xFFFF
MAX_TABLE_ENTRIES = 0x10000

# fmt: off
_WS2_32 = {
    1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername", 6: "getsockname", 7: "getsockopt",
    8: "htonl", 9: "htons", 10: "ioctlsocket", 11: "inet_addr", 12: "inet_ntoa", 13: "listen", 14: "ntohl",
    15: "ntohs", 16: "recv", 17: "recvfrom", 18: "select", 19: "send", 20: "sendto", 21: "setsockopt",
    22: "shutdown", 23: "socket", 51: "gethostbyaddr", 52: "gethostbyname", 53: "getprotobyname",
    54: "getprotobynumber", 55: "getservbyname", 56: "getservbyport", 57: "gethostname", 101: "WSAAsyncSelect",
    102: "WSAAsyncGetHostByAddr", 103: "WSAAsyncGetHostByName", 104: "WSAAsyncGetProtoByNumber",
    105: "WSAAsyncGetProtoByName", 106: "WSAAsyncGetServByPort", 107: "WSAAsyncGetServByName",
    108: "WSACancelAsyncRequest", 109: "WSASetBlockingHook", 110: "WSAUnhookBlockingHook", 111: "WSAGetLastError",
    112: "WSASetLastError", 113: "WSACancelBlockingCall", 114: "WSAIsBlocking", 115: "WSAStartup",
    116: "WSACleanup", 151: "__WSAFDIsSet", 500: "WEP",
}

_WSOCK32 = {
    1: "accept", 2: "bind", 3: "closesocket", 4: "connect", 5: "getpeername", 6: "getsockname", 7: "getsockopt",
    8: "htonl", 9: "htons", 10: "inet_addr", 11: "inet_ntoa", 12: "ioctlsocket", 13: "listen", 14: "ntohl",
    15: "ntohs", 16: "recv", 17: "recvfrom", 18: "select", 19: "send", 20: "sendto", 21: "setsockopt",
    22: "shutdown", 23: "socket", 24: "MigrateWinsockConfiguration", 51: "gethostbyaddr", 52: "gethostbyname",
    53: "getprotobyname", 54: "getprotobynumber", 55: "getservbyname", 56: "getservbyport", 57: "gethostname",
    101: "WSAAsyncSelect", 102: "WSAAsyncGetHostByAddr", 103: "WSAAsyncGetHostByName",
    104: "WSAAsyncGetProtoByNumber", 105: "WSAAsyncGetProtoByName", 106: "WSAAsyncGetServByPort",
    107: "WSAAsyncGetServByName", 108: "WSACancelAsyncRequest", 109: "WSASetBlockingHook",
    110: "WSAUnhookBlockingHook", 111: "WSAGetLastError", 112: "WSASetLastError", 113: "WSACancelBlockingCall",
    114: "WSAIsBlocking", 115: "WSAStartup", 116: "WSACleanup", 151: "__WSAFDIsSet", 500: "WEP",
    1000: "WSApSetPostRoutine", 1100: "inet_network", 1101: "getnetbyname", 1102: "rcmd", 1103: "rexec",
    1104: "rresvport", 1105: "sethostname", 1106: "dn_expand", 1107: "WSARecvEx", 1108: "s_perror",
    1109: "GetAddressByNameA", 1110: "GetAddressByNameW", 1111: "EnumProtocolsA", 1112: "EnumProtocolsW",
    1113: "GetTypeByNameA", 1114: "GetTypeByNameW", 1115: "GetNameByTypeA", 1116: "GetNameByTypeW",
    1117: "SetServiceA", 1118: "SetServiceW", 1119: "GetServiceA", 1120: "GetServiceW", 1130: "NPLoadNameSpaces",
    1140: "TransmitFile", 1141: "AcceptEx", 1142: "GetAcceptExSockaddrs",
}

_OLEAUT32 = {
    2: "SysAllocString", 3: "SysReAllocString", 4: "SysAllocStringLen", 5: "SysReAllocStringLen",
    6: "SysFreeString", 7: "SysStringLen", 8: "VariantInit", 9: "VariantClear", 10: "VariantCopy",
    11: "VariantCopyInd", 12: "VariantChangeType", 13: "VariantTimeToDosDateTime", 14: "DosDateTimeToVariantTime",
    15: "SafeArrayCreate", 16: "SafeArrayDestroy", 17: "SafeArrayGetDim", 18: "SafeArrayGetElemsize",
    19: "SafeArrayGetUBound", 20: "SafeArrayGetLBound", 21: "SafeArrayLock", 22: "SafeArrayUnlock",
    23: "SafeArrayAccessData", 24: "SafeArrayUnaccessData", 25: "SafeArrayGetElement", 26: "SafeArrayPutElement",
    27: "SafeArrayCopy", 28: "DispGetParam", 29: "DispGetIDsOfNames", 30: "DispInvoke", 31: "CreateDispTypeInfo",
    32: "CreateStdDispatch", 33: "RegisterActiveObject", 34: "RevokeActiveObject", 35: "GetActiveObject",
    36: "SafeArrayAllocDescriptor", 37: "SafeArrayAllocData", 38: "SafeArrayDestroyDescriptor",
    39: "SafeArrayDestroyData", 40: "SafeArrayRedim", 41: "SafeArrayAllocDescriptorEx", 42: "SafeArrayCreateEx",
    43: "SafeArrayCreateVectorEx", 44: "SafeArraySetRecordInfo", 45: "SafeArrayGetRecordInfo",
    46: "VarParseNumFromStr", 47: "VarNumFromParseNum", 48: "VarI2FromUI1", 49: "VarI2FromI4", 50: "VarI2FromR4",
    51: "VarI2FromR8", 52: "VarI2FromCy", 53: "VarI2FromDate", 54: "VarI2FromStr", 55: "VarI2FromDisp",
    56: "VarI2FromBool", 57: "SafeArraySetIID", 58: "VarI4FromUI1", 59: "VarI4FromI2", 60: "VarI4FromR4",
    61: "VarI4FromR8", 62: "VarI4FromCy", 63: "VarI4FromDate", 64: "VarI4FromStr", 65: "VarI4FromDisp",
    66: "VarI4FromBool", 67: "SafeArrayGetIID", 68: "VarR4FromUI1", 69: "VarR4FromI2", 70: "VarR4FromI4",
    71: "VarR4FromR8", 72: "VarR4FromCy", 73: "VarR4FromDate", 74: "VarR4FromStr", 75: "VarR4FromDisp",
    76: "VarR4FromBool", 77: "SafeArrayGetVartype", 78: "VarR8FromUI1", 79: "VarR8FromI2", 80: "VarR8FromI4",
    81: "VarR8FromR4", 82: "VarR8FromCy", 83: "VarR8FromDate", 84: "VarR8FromStr", 85: "VarR8FromDisp",
    86: "VarR8FromBool", 87: "VarFormat", 88: "VarDateFromUI1", 89: "VarDateFromI2", 90: "VarDateFromI4",
    91: "VarDateFromR4", 92: "VarDateFromR8", 93: "VarDateFromCy", 94: "VarDateFromStr", 95: "VarDateFromDisp",
    96: "VarDateFromBool", 97: "VarFormatDateTime", 98: "VarCyFromUI1", 99: "VarCyFromI2", 100: "VarCyFromI4",
    101: "VarCyFromR4", 102: "VarCyFromR8", 103: "VarCyFromDate", 104: "VarCyFromStr", 105: "VarCyFromDisp",
    106: "VarCyFromBool", 107: "VarFormatNumber", 108: "VarBstrFromUI1", 109: "VarBstrFromI2", 110: "VarBstrFromI4",
    111: "VarBstrFromR4", 112: "VarBstrFromR8", 113: "VarBstrFromCy", 114: "VarBstrFromDate",
    115: "VarBstrFromDisp", 116: "VarBstrFromBool", 117: "VarFormatPercent", 118: "VarBoolFromUI1",
    119: "VarBoolFromI2", 120: "VarBoolFromI4", 121: "VarBoolFromR4", 122: "VarBoolFromR8", 123: "VarBoolFromDate",
    124: "VarBoolFromCy", 125: "VarBoolFromStr", 126: "VarBoolFromDisp", 127: "VarFormatCurrency",
    128: "VarWeekdayName", 129: "VarMonthName", 130: "VarUI1FromI2", 131: "VarUI1FromI4", 132: "VarUI1FromR4",
    133: "VarUI1FromR8", 134: "VarUI1FromCy", 135: "VarUI1FromDate", 136: "VarUI1FromStr", 137: "VarUI1FromDisp",
    138: "VarUI1FromBool", 139: "VarFormatFromTokens", 140: "VarTokenizeFormatString", 141: "VarAdd", 142: "VarAnd",
    143: "VarDiv", 146: "DispCallFunc", 147: "VariantChangeTypeEx", 148: "SafeArrayPtrOfIndex",
    149: "SysStringByteLen", 150: "SysAllocStringByteLen", 152: "VarEqv", 153: "VarIdiv", 154: "VarImp",
    155: "VarMod", 156: "VarMul", 157: "VarOr", 158: "VarPow", 159: "VarSub", 160: "CreateTypeLib",
    161: "LoadTypeLib", 162: "LoadRegTypeLib", 163: "RegisterTypeLib", 164: "QueryPathOfRegTypeLib",
    165: "LHashValOfNameSys", 166: "LHashValOfNameSysA", 167: "VarXor", 168: "VarAbs", 169: "VarFix",
    170: "OaBuildVersion", 171: "ClearCustData", 172: "VarInt", 173: "VarNeg", 174: "VarNot", 175: "VarRound",
    176: "VarCmp", 177: "VarDecAdd", 178: "VarDecDiv", 179: "VarDecMul", 180: "CreateTypeLib2", 181: "VarDecSub",
    182: "VarDecAbs", 183: "LoadTypeLibEx", 184: "SystemTimeToVariantTime", 185: "VariantTimeToSystemTime",
    186: "UnRegisterTypeLib", 187: "VarDecFix", 188: "VarDecInt", 189: "VarDecNeg", 190: "VarDecFromUI1",
    191: "VarDecFromI2", 192: "VarDecFromI4", 193: "VarDecFromR4", 194: "VarDecFromR8", 195: "VarDecFromDate",
    196: "VarDecFromCy", 197: "VarDecFromStr", 198: "VarDecFromDisp", 199: "VarDecFromBool", 200: "GetErrorInfo",
    201: "SetErrorInfo", 202: "CreateErrorInfo", 203: "VarDecRound", 204: "VarDecCmp", 205: "VarI2FromI1",
    206: "VarI2FromUI2", 207: "VarI2FromUI4", 208: "VarI2FromDec", 209: "VarI4FromI1", 210: "VarI4FromUI2",
    211: "VarI4FromUI4", 212: "VarI4FromDec", 213: "VarR4FromI1", 214: "VarR4FromUI2", 215: "VarR4FromUI4",
    216: "VarR4FromDec", 217: "VarR8FromI1", 218: "VarR8FromUI2", 219: "VarR8FromUI4", 220: "VarR8FromDec",
    221: "VarDateFromI1", 222: "VarDateFromUI2", 223: "VarDateFromUI4", 224: "VarDateFromDec", 225: "VarCyFromI1",
    226: "VarCyFromUI2", 227: "VarCyFromUI4", 228: "VarCyFromDec", 229: "VarBstrFromI1", 230: "VarBstrFromUI2",
    231: "VarBstrFromUI4", 232: "VarBstrFromDec", 233: "VarBoolFromI1", 234: "VarBoolFromUI2",
    235: "VarBoolFromUI4", 236: "VarBoolFromDec", 237: "VarUI1FromI1", 238: "VarUI1FromUI2", 239: "VarUI1FromUI4",
    240: "VarUI1FromDec", 241: "VarDecFromI1", 242: "VarDecFromUI2", 243: "VarDecFromUI4", 244: "VarI1FromUI1",
    245: "VarI1FromI2", 246: "VarI1FromI4", 247: "VarI1FromR4", 248: "VarI1FromR8", 249: "VarI1FromDate",
    250: "VarI1FromCy", 251: "VarI1FromStr", 252: "VarI1FromDisp", 253: "VarI1FromBool", 254: "VarI1FromUI2",
    255: "VarI1FromUI4", 256: "VarI1FromDec", 257: "VarUI2FromUI1", 258: "VarUI2FromI2", 259: "VarUI2FromI4",
    260: "VarUI2FromR4", 261: "VarUI2FromR8", 262: "VarUI2FromDate", 263: "VarUI2FromCy", 264: "VarUI2FromStr",
    265: "VarUI2FromDisp", 266: "VarUI2FromBool", 267: "VarUI2FromI1", 268: "VarUI2FromUI4", 269: "VarUI2FromDec",
    270: "VarUI4FromUI1", 271: "VarUI4FromI2", 272: "VarUI4FromI4", 273: "VarUI4FromR4", 274: "VarUI4FromR8",
    275: "VarUI4FromDate", 276: "VarUI4FromCy", 277: "VarUI4FromStr", 278: "VarUI4FromDisp", 279: "VarUI4FromBool",
    280: "VarUI4FromI1", 281: "VarUI4FromUI2", 282: "VarUI4FromDec", 283: "BSTR_UserSize", 284: "BSTR_UserMarshal",
    285: "BSTR_UserUnmarshal", 286: "BSTR_UserFree", 287: "VARIANT_UserSize", 288: "VARIANT_UserMarshal",
    289: "VARIANT_UserUnmarshal", 290: "VARIANT_UserFree", 291: "LPSAFEARRAY_UserSize",
    292: "LPSAFEARRAY_UserMarshal", 293: "LPSAFEARRAY_UserUnmarshal", 294: "LPSAFEARRAY_UserFree",
    295: "LPSAFEARRAY_Size", 296: "LPSAFEARRAY_Marshal", 297: "LPSAFEARRAY_Unmarshal", 298: "VarDecCmpR8",
    299: "VarCyAdd", 303: "VarCyMul", 304: "VarCyMulI4", 305: "VarCySub", 306: "VarCyAbs", 307: "VarCyFix",
    308: "VarCyInt", 309: "VarCyNeg", 310: "VarCyRound", 311: "VarCyCmp", 312: "VarCyCmpR8", 313: "VarBstrCat",
    314: "VarBstrCmp", 315: "VarR8Pow", 316: "VarR4CmpR8", 317: "VarR8Round", 318: "VarCat",
    319: "VarDateFromUdateEx", 322: "GetRecordInfoFromGuids", 323: "GetRecordInfoFromTypeInfo",
    325: "SetVarConversionLocaleSetting", 326: "GetVarConversionLocaleSetting", 327: "SetOaNoCache",
    329: "VarCyMulI8", 330: "VarDateFromUdate", 331: "VarUdateFromDate", 332: "GetAltMonthNames",
    333: "VarI8FromUI1", 334: "VarI8FromI2", 335: "VarI8FromR4", 336: "VarI8FromR8", 337: "VarI8FromCy",
    338: "VarI8FromDate", 339: "VarI8FromStr", 340: "VarI8FromDisp", 341: "VarI8FromBool", 342: "VarI8FromI1",
    343: "VarI8FromUI2", 344: "VarI8FromUI4", 345: "VarI8FromDec", 346: "VarI2FromI8", 347: "VarI2FromUI8",
    348: "VarI4FromI8", 349: "VarI4FromUI8", 360: "VarR4FromI8", 361: "VarR4FromUI8", 362: "VarR8FromI8",
    363: "VarR8FromUI8", 364: "VarDateFromI8", 365: "VarDateFromUI8", 366: "VarCyFromI8", 367: "VarCyFromUI8",
    368: "VarBstrFromI8", 369: "VarBstrFromUI8", 370: "VarBoolFromI8", 371: "VarBoolFromUI8", 372: "VarUI1FromI8",
    373: "VarUI1FromUI8", 374: "VarDecFromI8", 375: "VarDecFromUI8", 376: "VarI1FromI8", 377: "VarI1FromUI8",
    378: "VarUI2FromI8", 379: "VarUI2FromUI8", 401: "OleLoadPictureEx", 402: "OleLoadPictureFileEx",
    411: "SafeArrayCreateVector", 412: "SafeArrayCopyData", 413: "VectorFromBstr", 414: "BstrFromVector",
    415: "OleIconToCursor", 416: "OleCreatePropertyFrameIndirect", 417: "OleCreatePropertyFrame",
    418: "OleLoadPicture", 419: "OleCreatePictureIndirect", 420: "OleCreateFontIndirect", 421: "OleTranslateColor",
    422: "OleLoadPictureFile", 423: "OleSavePictureFile", 424: "OleLoadPicturePath", 425: "VarUI4FromI8",
    426: "VarUI4FromUI8", 427: "VarI8FromUI8", 428: "VarUI8FromI8", 429: "VarUI8FromUI1", 430: "VarUI8FromI2",
    431: "VarUI8FromR4", 432: "VarUI8FromR8", 433: "VarUI8FromCy", 434: "VarUI8FromDate", 435: "VarUI8FromStr",
    436: "VarUI8FromDisp", 437: "VarUI8FromBool", 438: "VarUI8FromI1", 439: "VarUI8FromUI2", 440: "VarUI8FromUI4",
    441: "VarUI8FromDec", 442: "RegisterTypeLibForUser", 443: "UnRegisterTypeLibForUser",
    444: "OaEnablePerUserTLibRegistration", 445: "HWND_UserFree", 446: "HWND_UserMarshal", 447: "HWND_UserSize",
    448: "HWND_UserUnmarshal", 500: "OACleanup",
}

_SHELL32 = {
    2: "SHChangeNotifyRegister", 3: "SHDefExtractIconA", 4: "SHChangeNotifyDeregister", 6: "SHDefExtractIconW",
    9: "PifMgr_OpenProperties", 10: "PifMgr_GetProperties", 11: "PifMgr_SetProperties",
    13: "PifMgr_CloseProperties", 14: "SHStartNetConnectionDialogW", 16: "ILFindLastID", 17: "ILRemoveLastID",
    18: "ILClone", 19: "ILCloneFirst", 21: "ILIsEqual", 22: "DAD_DragEnterEx2", 23: "ILIsParent", 24: "ILFindChild",
    25: "ILCombine", 27: "ILSaveToStream", 28: "SHILCreateFromPath", 41: "IsLFNDriveA", 42: "IsLFNDriveW",
    43: "PathIsExe", 47: "PathMakeUniqueName", 49: "PathQualify", 51: "PathResolve", 59: "RestartDialog",
    62: "PickIconDlg", 63: "GetFileNameFromBrowse", 64: "DriveType", 66: "IsNetDrive", 67: "Shell_MergeMenus",
    68: "SHGetSetSettings", 71: "Shell_GetImageLists", 72: "Shell_GetCachedImageIndex",
    73: "SHShellFolderView_Message", 74: "SHCreateStdEnumFmtEtc", 75: "PathYetAnotherMakeUniqueName",
    77: "SHMapPIDLToSystemImageListIndex", 80: "SHOpenPropSheetW", 81: "OpenAs_RunDLL",
    83: "CIDLData_CreateFromIDArray", 85: "OpenRegStream", 88: "SHDoDragDrop", 89: "SHCloneSpecialIDList",
    90: "SHFindFiles", 92: "PathGetShortPath", 98: "SHGetRealIDL", 100: "SHRestricted", 102: "SHCoCreateInstance",
    103: "SignalFileOpen", 119: "IsLFNDrive", 125: "OpenAs_RunDLLA", 129: "DAD_AutoScroll", 131: "DAD_DragEnterEx",
    132: "DAD_DragLeave", 133: "OpenAs_RunDLLW", 134: "DAD_DragMove", 135: "PrepareDiscForBurnRunDllW",
    136: "DAD_SetDragImage", 137: "DAD_ShowDragImage", 138: "PrintersGetCommand_RunDLL",
    139: "PrintersGetCommand_RunDLLA", 147: "SHCLSIDFromString", 149: "SHFind_InitMenuPopup",
    150: "PrintersGetCommand_RunDLLW", 152: "ILGetSize", 153: "ILGetNext", 154: "ILAppendID", 155: "ILFree",
    157: "ILCreateFromPath", 162: "SHSimpleIDListFromPath", 164: "Win32DeleteFile", 165: "SHCreateDirectory",
    167: "SHAddFromPropSheetExtArray", 168: "SHCreatePropSheetExtArray", 169: "SHDestroyPropSheetExtArray",
    170: "SHReplaceFromPropSheetExtArray", 171: "PathCleanupSpec", 173: "SHValidateUNC",
    174: "SHCreateShellFolderViewEx", 176: "SHSetInstanceExplorer", 178: "SHObjectProperties",
    179: "SHGetNewLinkInfoA", 180: "SHGetNewLinkInfoW", 182: "ShellMessageBoxW", 183: "ShellMessageBoxA",
    189: "ILCreateFromPathA", 190: "ILCreateFromPathW", 191: "SHUpdateImageA", 192: "SHUpdateImageW",
    193: "SHHandleUpdateImage", 195: "SHFree", 196: "SHAlloc", 199: "RealShellExecuteA", 207: "RealShellExecuteExA",
    208: "RealShellExecuteExW", 226: "RealShellExecuteW", 228: "SHHelpShortcuts_RunDLL",
    229: "SHHelpShortcuts_RunDLLA", 231: "SHSetFolderPathA", 232: "SHSetFolderPathW",
    238: "SHHelpShortcuts_RunDLLW", 239: "PathIsSlowW", 240: "PathIsSlowA", 245: "SHTestTokenMembership",
    614: "WaitForExplorerRestartW", 644: "SHChangeNotification_Lock", 645: "SHChangeNotification_Unlock",
    652: "WriteCabinetState", 654: "ReadCabinetState", 680: "IsUserAnAdmin", 682: "StgMakeUniqueName",
    685: "SHPropStgCreate", 688: "SHPropStgReadMultiple", 689: "SHPropStgWriteMultiple",
    701: "CDefFolderMenu_Create2", 709: "SHGetSetFolderCustomSettings", 716: "SHMultiFileProperties",
    727: "SHGetImageList", 730: "RestartDialogEx", 743: "SHCreateFileExtractIconW", 747: "SHLimitInputEdit",
    750: "SHGetAttributesFromDataObject", 846: "ILLoadFromStreamEx", 919: "GetSystemPersistedStorageItemList",
    920: "CreateStorageItemFromPath_PartialTrustCaller", 921: "CreateStorageItemFromShellItem_FullTrustCaller",
    925: "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage",
    929: "CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle",
    931: "CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage",
    935: "CreateStorageItemFromPath_FullTrustCaller", 936: "CreateStorageItemFromPath_FullTrustCaller_ForPackage",
    937: "CStorageItem_GetValidatedStorageItemObject", 941: "IsProcessAnExplorer", 942: "IsDesktopExplorerProcess",
}
_SHLWAPI = {
    1: "ParseURLA", 2: "ParseURLW", 7: "SHAllocShared", 8: "SHLockShared", 9: "SHUnlockShared", 10: "SHFreeShared",
    12: "SHCreateMemStream", 14: "GetAcceptLanguagesA", 15: "GetAcceptLanguagesW", 16: "SHCreateThread",
    29: "IsCharSpaceW", 151: "StrCmpNCA", 152: "StrCmpNCW", 153: "StrCmpNICA", 154: "StrCmpNICW", 155: "StrCmpCA",
    156: "StrCmpCW", 157: "StrCmpICA", 158: "StrCmpICW", 163: "IUnknown_QueryStatus", 164: "IUnknown_Exec",
    168: "ConnectToConnectionPoint", 169: "IUnknown_AtomicRelease", 172: "IUnknown_GetWindow",
    174: "IUnknown_SetSite", 176: "IUnknown_QueryService", 184: "IStream_Read", 185: "SHMessageBoxCheckA",
    191: "SHMessageBoxCheckW", 199: "IUnknown_Set", 203: "SHStripMneumonicA", 204: "SHIsChildOrSelf",
    212: "IStream_Write", 213: "IStream_Reset", 214: "IStream_Size", 215: "SHAnsiToUnicode", 217: "SHUnicodeToAnsi",
    218: "SHUnicodeToAnsiCP", 219: "QISearch", 225: "SHStripMneumonicW", 236: "SHPinDllOfCLSID",
    256: "IUnknown_GetSite", 270: "GUIDFromStringW", 276: "WhichPlatform", 278: "SHCreateWorkerWindowW",
    280: "SHRegGetIntW", 281: "SHPackDispParamsV", 345: "SHAnsiToAnsi", 346: "SHUnicodeToUnicode",
    353: "SHFormatDateTimeA", 354: "SHFormatDateTimeW", 377: "MLLoadLibraryA", 378: "MLLoadLibraryW",
    388: "ShellMessageBoxW", 432: "SHSendMessageBroadcastA", 433: "SHSendMessageBroadcastW", 437: "IsOS",
    446: "PathFileExistsAndAttributesW", 462: "UrlFixupW", 467: "SHRunIndirectRegClientCommand",
    487: "SHLoadIndirectString",
}
_COMCTL32 = {
    2: "MenuHelp", 3: "ShowHideMenuCtl", 4: "GetEffectiveClientRect", 5: "DrawStatusTextA",
    6: "CreateStatusWindowA", 7: "CreateToolbar", 8: "CreateMappedBitmap", 9: "DPA_LoadStream",
    10: "DPA_SaveStream", 11: "DPA_Merge", 12: "CreatePropertySheetPage", 13: "MakeDragList", 14: "LBItemFromPt",
    15: "DrawInsert", 16: "CreateUpDownControl", 17: "InitCommonControls", 152: "FreeMRUList", 236: "Str_SetPtrW",
    320: "DSA_Create", 321: "DSA_Destroy", 322: "DSA_GetItem", 323: "DSA_GetItemPtr", 324: "DSA_InsertItem",
    325: "DSA_SetItem", 326: "DSA_DeleteItem", 327: "DSA_DeleteAllItems", 328: "DPA_Create", 329: "DPA_Destroy",
    330: "DPA_Grow", 331: "DPA_Clone", 332: "DPA_GetPtr", 333: "DPA_GetPtrIndex", 334: "DPA_InsertPtr",
    335: "DPA_SetPtr", 336: "DPA_DeletePtr", 337: "DPA_DeleteAllPtrs", 338: "DPA_Sort", 339: "DPA_Search",
    340: "DPA_CreateEx", 385: "DPA_EnumCallback", 386: "DPA_DestroyCallback", 387: "DSA_EnumCallback",
    388: "DSA_DestroyCallback", 400: "CreateMRUListW", 401: "AddMRUStringW", 403: "EnumMRUListW",
    410: "SetWindowSubclass", 412: "RemoveWindowSubclass", 413: "DefSubclassProc",
}

# fmt: on

#: canonical module name -> {ordinal: export name} (read-only).
KNOWN_ORDINALS: Mapping[str, Mapping[int, str]] = MappingProxyType({
    "comctl32": MappingProxyType(_COMCTL32),
    "oleaut32": MappingProxyType(_OLEAUT32),
    "shell32": MappingProxyType(_SHELL32),
    "shlwapi": MappingProxyType(_SHLWAPI),
    "ws2_32": MappingProxyType(_WS2_32),
    "wsock32": MappingProxyType(_WSOCK32),
})


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def lookup_ordinal(module: Optional[str], ordinal: int,
                   tables: Optional[Mapping[str, Mapping[int, str]]] = None) -> Optional[str]:
    """Export name of ``ordinal`` in ``module``, or ``None`` when unknown.

    ``tables`` (canonical module -> {ordinal: name}, for example read from the
    type libraries of the analysed binary) take precedence over
    :data:`KNOWN_ORDINALS`.
    """
    if not module or not _is_int(ordinal) or not 0 < ordinal <= MAX_ORDINAL:
        return None
    key = canonical_module(module)
    for source in (tables, KNOWN_ORDINALS):
        if not source:
            continue
        table = source.get(key)
        if table:
            name = table.get(ordinal)
            if isinstance(name, str) and name:
                return name
    return None


def ordinal_placeholder(module: Optional[str], ordinal: int) -> str:
    """Identifier for an ordinal whose name is unknown: ``Ordinal_ws2_32_200`` or ``Ordinal_200``."""
    if not _is_int(ordinal) or not 0 <= ordinal <= MAX_ORDINAL:
        raise ValueError("ordinal must be in [0, 0xFFFF]")
    canonical = canonical_module(module) if module else ""
    if canonical:
        return f"Ordinal_{c_identifier(canonical)}_{ordinal}"
    return f"Ordinal_{ordinal}"


def parse_ordinal_table(obj: object) -> dict:
    """Validate an ordinal table from an untrusted source.

    Accepts a mapping of ordinals (``int`` or decimal ``str`` such as the
    ``{"9": "htons"}`` tables in Binary Ninja type-library metadata) to export
    names.  Entries with an invalid ordinal or an implausible name are
    skipped; a non-mapping raises :class:`ParseError` and an oversized table
    :class:`LimitError`.
    """
    if not isinstance(obj, Mapping):
        raise ParseError(f"an ordinal table must be a mapping, not {type(obj).__name__}")
    if len(obj) > MAX_TABLE_ENTRIES:
        raise LimitError(f"ordinal table has more than {MAX_TABLE_ENTRIES} entries")
    table = {}
    for key, name in obj.items():
        if _is_int(key):
            ordinal = key
        elif isinstance(key, str) and 0 < len(key) <= 5 and key.isascii() and key.isdigit():
            ordinal = int(key)
        else:
            continue
        if not 0 < ordinal <= MAX_ORDINAL or not isinstance(name, str) or not is_plausible_api_name(name):
            continue
        table[ordinal] = name
    return dict(sorted(table.items()))


MAX_ORDINAL_MODULES = 512


def parse_ordinal_file(data: object) -> dict:
    """Validate a user ordinal file: ``{"module.dll": {"115": "Name", ...}, ...}`` (JSON text or a mapping).

    Module names are canonicalised (``"MFC42.DLL"`` -> ``"mfc42"``); each
    table is checked with :func:`parse_ordinal_table`.  Raises
    :class:`ParseError` for malformed input.
    """
    if isinstance(data, (str, bytes, bytearray)):
        from .serialize import parse_json

        data = parse_json(data)
    if not isinstance(data, Mapping):
        raise ParseError("an ordinal file must map module names to ordinal tables")
    if len(data) > MAX_ORDINAL_MODULES:
        raise LimitError(f"more than {MAX_ORDINAL_MODULES} modules in the ordinal file")
    tables = {}
    for module, table in data.items():
        if not isinstance(module, str):
            raise ParseError("module names must be strings")
        key = canonical_module(module)
        if not key:
            raise ParseError(f"{module!r} is not a module name")
        try:
            tables[key] = parse_ordinal_table(table)
        except ParseError as exc:
            raise ParseError(f"{module}: {exc}") from None
    return tables
