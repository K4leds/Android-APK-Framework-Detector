#!/usr/bin/env python3
"""
APK Framework Detector
Accurately detects the framework used to build an Android APK.

Usage:
    python apk_detector.py <apk_path>
    python apk_detector.py <apk_path> -v

Author: https://github.com/[your-username]
License: MIT
"""

import sys
import os
import zipfile
from pathlib import Path
import argparse
from typing import Dict, List
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

try:
    from androguard.core.apk import APK as AG_APK
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    ANDROGUARD_AVAILABLE = True
except ImportError:
    ANDROGUARD_AVAILABLE = False

try:
    from apkutils2 import APK
    APKUTILS_AVAILABLE = True
except ImportError:
    APKUTILS_AVAILABLE = False

__version__ = "1.0.0"

@dataclass
class DetectionResult:
    """Represents a framework detection result"""
    framework: str
    confidence: float
    version: str = ""
    indicators_found: List[str] = None

    def __post_init__(self):
        if self.indicators_found is None:
            self.indicators_found = []

class APKFrameworkDetector:
    """Main detector class for analyzing APK files"""

    def __init__(self, apk_path: str, verbose: bool = False):
        self.apk_path = Path(apk_path)
        if not self.apk_path.exists():
            raise FileNotFoundError(f"APK not found: {apk_path}")

        self.verbose = verbose
        self.zip = zipfile.ZipFile(self.apk_path)
        self.file_list = set(self.zip.namelist())

        # Cache for performance
        self._dex_content_cache = {}
        self._manifest_cache = None

        # Framework signatures with weighted scoring
        self.frameworks = {
            'flutter': {
                'critical_files': {
                    'lib/arm64-v8a/libflutter.so': 40,
                    'lib/armeabi-v7a/libflutter.so': 40,
                    'lib/x86_64/libflutter.so': 35,
                },
                'strong_files': {
                    'assets/flutter_assets/': 30,
                    'assets/flutter_assets/kernel_blob.bin': 25,
                    'assets/flutter_assets/isolate_snapshot_data': 25,
                    'assets/flutter_assets/vm_snapshot_data': 20,
                },
                'classes': {
                    'io/flutter/embedding/android/FlutterActivity': 15,
                    'io/flutter/embedding/engine/FlutterEngine': 15,
                    'io/flutter/app/FlutterApplication': 10,
                    'io/flutter/': 5,
                },
                'strings': ['flutter', 'dart:'],
                'version_patterns': {
                    'assets/flutter_assets/kernel_blob.bin': r'Flutter\s+(\d+\.\d+\.\d+)',
                },
                'threshold': 60,
            },
            'react_native': {
                'critical_files': {
                    'assets/index.android.bundle': 50,
                    'index.android.bundle': 50,
                },
                'strong_files': {
                    'lib/arm64-v8a/libhermes.so': 35,
                    'lib/armeabi-v7a/libhermes.so': 35,
                    'lib/arm64-v8a/libreactnativejni.so': 30,
                    'lib/armeabi-v7a/libreactnativejni.so': 30,
                    'lib/arm64-v8a/libjscexecutor.so': 25,
                    'lib/arm64-v8a/libjsi.so': 20,
                    'assets/index.android.bundle.meta': 15,
                },
                'classes': {
                    'com/facebook/react/ReactActivity': 20,
                    'com/facebook/react/ReactApplication': 20,
                    'com/facebook/react/ReactPackage': 15,
                    'com/facebook/react/bridge/ReactBridge': 15,
                    'com/facebook/react/': 5,
                },
                'strings': ['ReactNativeHost', 'ReactInstanceManager'],
                'version_patterns': {},
                'threshold': 60,
            },
            'capacitor': {
                'critical_files': {
                    'assets/public/index.html': 40,
                    'assets/public/': 35,
                },
                'strong_files': {
                    'assets/capacitor.config.json': 30,
                    'assets/capacitor.plugins.json': 25,
                    'assets/public/capacitor.js': 20,
                    'assets/public/plugins/': 15,
                },
                'classes': {
                    'com/getcapacitor/BridgeActivity': 25,
                    'com/getcapacitor/Bridge': 20,
                    'com/getcapacitor/Plugin': 15,
                    'com/getcapacitor/': 5,
                },
                'strings': ['capacitor', 'ionicframework'],
                'version_patterns': {},
                'threshold': 50,
            },
            'cordova': {
                'critical_files': {
                    'assets/www/cordova.js': 50,
                    'assets/www/cordova_plugins.js': 40,
                },
                'strong_files': {
                    'assets/www/index.html': 20,
                    'res/xml/config.xml': 25,
                    'assets/www/plugins/': 20,
                },
                'classes': {
                    'org/apache/cordova/CordovaActivity': 25,
                    'org/apache/cordova/CordovaWebView': 20,
                    'org/apache/cordova/CordovaPlugin': 15,
                    'org/apache/cordova/': 5,
                },
                'strings': ['cordova', 'org.apache.cordova'],
                'version_patterns': {},
                'threshold': 50,
            },
            'ionic': {
                'critical_files': {
                    'assets/www/build/main.js': 30,
                },
                'strong_files': {
                    'assets/www/build/polyfills.js': 15,
                    'assets/www/build/vendor.js': 15,
                },
                'classes': {},
                'strings': ['ionic', '@ionic/'],
                'version_patterns': {},
                'threshold': 40,
            },
            'xamarin': {
                'critical_files': {
                    'lib/arm64-v8a/libmonosgen-2.0.so': 40,
                    'lib/armeabi-v7a/libmonosgen-2.0.so': 40,
                    'lib/arm64-v8a/libmonodroid.so': 40,
                    'lib/armeabi-v7a/libmonodroid.so': 40,
                },
                'strong_files': {
                    'lib/arm64-v8a/libmono-android.so': 25,
                    'lib/arm64-v8a/libmono-native.so': 20,
                    'assemblies/': 30,
                    'lib/arm64-v8a/libxa-internal-api.so': 20,
                },
                'classes': {
                    'mono/MonoRuntimeProvider': 20,
                    'mono/android/': 15,
                    'md5': 10,
                },
                'strings': ['xamarin', 'mono.android'],
                'version_patterns': {},
                'threshold': 50,
            },
            'unity': {
                'critical_files': {
                    'lib/arm64-v8a/libunity.so': 50,
                    'lib/armeabi-v7a/libunity.so': 50,
                },
                'strong_files': {
                    'assets/bin/Data/': 30,
                    'assets/bin/Data/Managed/': 25,
                    'assets/bin/Data/Resources/': 20,
                    'lib/arm64-v8a/libil2cpp.so': 30,
                    'assets/bin/Data/globalgamemanagers': 25,
                },
                'classes': {
                    'com/unity3d/player/UnityPlayerActivity': 20,
                    'com/unity3d/player/UnityPlayer': 15,
                    'com/unity3d/': 5,
                },
                'strings': ['unity', 'UnityEngine'],
                'version_patterns': {
                    'assets/bin/Data/globalgamemanagers': r'(\d+\.\d+\.\d+)',
                },
                'threshold': 60,
            },
            'nativescript': {
                'critical_files': {
                    'assets/app/': 30,
                    'assets/app/bundle.js': 35,
                },
                'strong_files': {
                    'assets/app/package.json': 25,
                    'lib/arm64-v8a/libnativescript.so': 30,
                    'lib/armeabi-v7a/libnativescript.so': 30,
                },
                'classes': {
                    'com/tns/Runtime': 25,
                    'com/tns/': 10,
                },
                'strings': ['nativescript', 'tns-core-modules'],
                'version_patterns': {},
                'threshold': 50,
            },
            'kotlin_multiplatform': {
                'critical_files': {},
                'strong_files': {
                    'META-INF/kotlin-multiplatform.kotlin_module': 40,
                },
                'classes': {
                    'kotlin/': 5,
                    'kotlinx/coroutines/': 10,
                },
                'strings': ['kotlin.multiplatform'],
                'version_patterns': {},
                'threshold': 40,
            },
            'pwa': {
                'critical_files': {
                    'assets/www/manifest.json': 30,
                    'assets/www/sw.js': 30,
                    'assets/www/service-worker.js': 30,
                },
                'strong_files': {
                    'assets/www/workbox-': 20,
                },
                'classes': {},
                'strings': ['service worker', 'pwa'],
                'version_patterns': {},
                'threshold': 40,
            },
        }

    def detect(self) -> List[DetectionResult]:
        """
        Detect framework(s) used in the APK.
        Returns a list of DetectionResult objects sorted by confidence.
        """
        # Pre-load DEX data if androguard is available (skip if verbose is off for speed)
        if ANDROGUARD_AVAILABLE and self.verbose:
            self._load_dex_classes()

        results = []

        # Check each framework in parallel for speed
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = {
                executor.submit(self._check_framework, name, data): name
                for name, data in self.frameworks.items()
            }

            for future in as_completed(futures):
                result = future.result()
                if result and result.confidence >= self.frameworks[result.framework].get('threshold', 50):
                    results.append(result)

        # Sort by confidence
        results.sort(key=lambda x: x.confidence, reverse=True)

        # Check for native Android if no strong hybrid framework detected
        if not results or results[0].confidence < 70:
            native_result = self._detect_native_android()
            if native_result:
                results.append(native_result)

        return results if results else [DetectionResult('unknown', 100, indicators_found=['No framework detected'])]

    def _check_framework(self, framework: str, data: Dict) -> DetectionResult:
        """Check if a specific framework is present"""
        score = 0
        indicators = []
        version = ""

        # Check critical files
        critical_score = 0
        for file_pattern, points in data.get('critical_files', {}).items():
            if self._file_exists(file_pattern):
                critical_score += points
                score += points
                indicators.append(f"✓ {file_pattern}")

                # Try version detection
                if file_pattern in data.get('version_patterns', {}):
                    detected_version = self._extract_version(file_pattern, data['version_patterns'][file_pattern])
                    if detected_version:
                        version = detected_version

        # Check strong indicators
        for file_pattern, points in data.get('strong_files', {}).items():
            if self._file_exists(file_pattern):
                score += points
                indicators.append(f"✓ {file_pattern}")

        # Check classes
        if ANDROGUARD_AVAILABLE and hasattr(self, '_dex_classes'):
            for class_pattern, points in data.get('classes', {}).items():
                if self._deep_class_check(class_pattern):
                    score += points
                    indicators.append(f"✓ Class: {class_pattern}")
        else:
            for class_pattern, points in data.get('classes', {}).items():
                if self._quick_class_check(class_pattern):
                    score += points
                    indicators.append(f"✓ Class: {class_pattern}")

        # Check strings
        for string_pattern in data.get('strings', []):
            if self._search_strings(string_pattern):
                score += 5
                indicators.append(f"✓ String: {string_pattern}")

        confidence = min(score, 100)

        # Penalize if missing critical indicators
        if data.get('critical_files') and critical_score == 0:
            confidence *= 0.3

        return DetectionResult(framework, confidence, version, indicators) if confidence > 0 else None

    def _file_exists(self, pattern: str) -> bool:
        """Check if file exists (supports wildcards)"""
        if pattern in self.file_list:
            return True

        if pattern.endswith('/'):
            return any(f.startswith(pattern) for f in self.file_list)

        if '*' in pattern:
            pattern_re = pattern.replace('*', '.*').replace('/', '\\/')
            return any(re.match(pattern_re, f) for f in self.file_list)

        return any(pattern in f for f in self.file_list)

    def _quick_class_check(self, class_pattern: str) -> bool:
        """Quick class existence check via string search in DEX"""
        if not class_pattern.startswith('L'):
            dex_pattern = f"L{class_pattern}"
        else:
            dex_pattern = class_pattern

        for dex_file in [f for f in self.file_list if f.endswith('.dex')]:
            if dex_file not in self._dex_content_cache:
                try:
                    with self.zip.open(dex_file) as f:
                        self._dex_content_cache[dex_file] = f.read(5 * 1024 * 1024)
                except:
                    continue

            if dex_pattern.encode() in self._dex_content_cache[dex_file]:
                return True

        return False

    def _load_dex_classes(self):
        """Load all DEX classes for accurate analysis"""
        if hasattr(self, '_dex_classes'):
            return

        self._dex_classes = set()
        try:
            apk = AG_APK(str(self.apk_path))
            for dex_bytes in apk.get_all_dex():
                try:
                    vm = DalvikVMFormat(dex_bytes)
                    self._dex_classes.update(cls.get_name() for cls in vm.get_classes())
                except:
                    continue
        except Exception as e:
            if self.verbose:
                print(f"Warning: Could not load DEX classes: {e}")

    def _deep_class_check(self, class_pattern: str) -> bool:
        """Accurate class check using parsed DEX data"""
        if not hasattr(self, '_dex_classes'):
            return False

        if class_pattern.endswith('/'):
            return any(cls.startswith(class_pattern) for cls in self._dex_classes)

        return any(class_pattern in cls for cls in self._dex_classes)

    def _search_strings(self, pattern: str) -> bool:
        """Search for string in manifest and DEX files"""
        manifest = self._get_manifest()
        if pattern.lower() in manifest.lower():
            return True

        for dex_content in self._dex_content_cache.values():
            try:
                if pattern.encode() in dex_content or pattern.lower().encode() in dex_content:
                    return True
            except:
                pass

        return False

    def _get_manifest(self) -> str:
        """Get manifest content (cached)"""
        if self._manifest_cache:
            return self._manifest_cache

        try:
            if ANDROGUARD_AVAILABLE:
                apk = AG_APK(str(self.apk_path))
                self._manifest_cache = apk.get_android_manifest_xml().toxml()
            elif APKUTILS_AVAILABLE:
                apk = APK(str(self.apk_path))
                self._manifest_cache = str(apk.get_manifest())
            else:
                with self.zip.open('AndroidManifest.xml') as f:
                    self._manifest_cache = f.read().decode('latin-1', errors='ignore')
        except Exception as e:
            if self.verbose:
                print(f"Warning: Could not parse manifest: {e}")
            self._manifest_cache = ""

        return self._manifest_cache

    def _extract_version(self, file_path: str, pattern: str) -> str:
        """Extract version number from file"""
        try:
            with self.zip.open(file_path) as f:
                content = f.read(10000).decode('utf-8', errors='ignore')
                match = re.search(pattern, content)
                if match:
                    return match.group(1)
        except:
            pass
        return ""

    def _detect_native_android(self) -> DetectionResult:
        """Detect if app is native Android"""
        indicators = []
        score = 0

        native_signs = [
            ('classes.dex', 20),
            ('lib/arm64-v8a/', 15),
            ('lib/armeabi-v7a/', 15),
            ('res/layout/', 20),
            ('resources.arsc', 20),
        ]

        for sign, points in native_signs:
            if self._file_exists(sign):
                score += points
                indicators.append(f"✓ {sign}")

        if self._quick_class_check('androidx/appcompat'):
            score += 15
            indicators.append("✓ AndroidX components")

        if self._quick_class_check('android/support/'):
            score += 10
            indicators.append("✓ Support library")

        # Check for Jetpack Compose
        compose_score = 0
        if self._quick_class_check('androidx/compose'):
            compose_score += 30
            indicators.append("✓ Jetpack Compose")

        if compose_score > 0:
            return DetectionResult('native_android_compose', min(score + compose_score, 100),
                                 indicators_found=indicators)

        if score >= 50:
            return DetectionResult('native_android', min(score, 100), indicators_found=indicators)

        return None


def print_results(results: List[DetectionResult], verbose: bool = False, simple: bool = False):
    """Print detection results in a clean format"""
    if not results:
        print("Unknown")
        return

    best = results[0]
    framework_name = best.framework.replace('_', ' ').title()

    # Simple mode: just output the framework name
    if simple:
        if best.version:
            print(f"{framework_name} {best.version}")
        else:
            print(framework_name)
        return

    # Standard mode: clean output
    print(f"\n{framework_name}", end="")
    if best.version:
        print(f" (v{best.version})", end="")
    print(f" - {best.confidence:.0f}% confidence")

    # Show additional frameworks if found
    if len(results) > 1 and results[1].confidence >= 60:
        print(f"Also detected: {results[1].framework.replace('_', ' ').title()} ({results[1].confidence:.0f}%)")

    # Verbose mode: show indicators
    if verbose:
        print(f"\nIndicators found:")
        for indicator in best.indicators_found[:5]:
            print(f"  {indicator}")

    print()


def supports_emoji() -> bool:
    """Check if terminal supports emoji"""
    try:
        if sys.platform == 'win32':
            return sys.stdout.encoding.lower() in ['utf-8', 'utf8']
        return True
    except:
        return False


def main():
    """Main entry point"""
    # Fix Windows console encoding
    if sys.platform == 'win32':
        try:
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        except:
            pass

    parser = argparse.ArgumentParser(
        description="APK Framework Detector - Detect which framework was used to build an Android APK",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python apk_detector.py app.apk              # Quick detection
  python apk_detector.py app.apk --simple     # Just output framework name
  python apk_detector.py app.apk -v           # Verbose with indicators

Supported Frameworks:
  Flutter, React Native, Capacitor, Cordova, Ionic,
  Xamarin, Unity, NativeScript, Kotlin Multiplatform,
  PWA, Native Android, Jetpack Compose
        """
    )
    parser.add_argument('apk_path', help='Path to APK file')
    parser.add_argument('-s', '--simple', action='store_true',
                       help='Simple output (just framework name)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Verbose output (show indicators)')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')

    args = parser.parse_args()

    try:
        import time
        start_time = time.time()

        detector = APKFrameworkDetector(args.apk_path, verbose=args.verbose)
        results = detector.detect()

        elapsed = time.time() - start_time

        print_results(results, verbose=args.verbose, simple=args.simple)

        if args.verbose:
            print(f"⚡ Analyzed in {elapsed:.2f}s")

    except FileNotFoundError as e:
        print(f"Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
