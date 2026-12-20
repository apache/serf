# Apache Serf

Welcome to Apache Serf, a high-performance asynchronous HTTP client library.

Apache Serf is an HTTP client library written in C, built upon the Apache
Portable Runtime (APR) library. It multiplexes connections, running the
read/write communication asynchronously. Memory copies and transformations
are kept to a minimum to provide high performance operation.

- Site: [serf.apache.org](https://serf.apache.org/)
- Code: [svn.apache.org/repos/asf/serf](https://svn.apache.org/repos/asf/serf/)
- Official **Read-Only** Git Mirror: [github.com/apache/serf](https://github.com/apache/serf/)
- Issues: [ASF Jira](https://issues.apache.org/jira/browse/SERF)
- Mail: [dev@serf.apache.org](mailto:dev@serf.apache.org)

## 1. Contributing

All contributions written by humans are welcome. However, **please do not
open pull requests on GitHub**: instead, send patches as text file attachments
to the project's [development mailing list](mailto:dev@serf.apache.org).
You're welcome to [subscribe](https://www.apache.org/foundation/mailinglists.html#request-addresses-for-unsubscribing)
to the list to receive replies. If you do not wish to subscribe, add a note to
your message asking to be copied on all replies.

## 2. Installation

### 2.1 Build systems

Apache Serf can use either SCons or CMake. Both build systems should offer
the same features.

A note on the required dependencies:

- APR and APR-Util must be at least version 1.3.0.
- Use a modern OpenSSL 3.x. Serf will work with OpenSSL 1.1.1 and maybe
  even 0.9.x, but those versions have known security bugs. LibreSSL seems
  to work, but we don't test it.
- Use the latest ZLib to avoid buffer overrun bugs.

### 2.2 SCons build system

You must use at least SCons version 2.3.5. If it is not installed
on your system and you do not have permissions to install it globally,
you can download and install the [scons-local](https://scons.org/pages/download.html)
package into your home directory. When installed privately, create a symlink
for `scons` in your `PATH` to `/path/to/scons/scons.py`, or invoke `scons.py`
directly.

Alternatively, create a virtual Python environment and install SCons via
pip (replace the path `~/scons_venv` with your preferred path):

    ```shell
    python3 -m venv ~/scons_venv
    ~/scons_venv/bin/pip install scons
    ```

In the build instructions below, make sure to include the full path to your
virtual environment:

    ```shell
    ~/scons_venv/bin/scons [...see below...]
    ```

#### 2.2.1 Building Apache Serf using SCons

To build serf:

    ```shell
    scons PREFIX=/path/to/prefix \
          APR=/path/to/apr APU=/path/to/apr-util \
          OPENSSL=/path/to/openssl ZLIB=/path/to/zlib \
          BROTLI=/path/to/brotli GSSAPI=/path/to/kerberos
    ```

The switches are recorded into `.saved_config`, so they only need to be
specified the first time scons is run.

`PREFIX` should specify where Apache Serf should be installed. It defaults to
`/usr/local`.

The default for the mandatory dependencies (`APR`, `APU`, `OPENSSL`, `ZLIB`)
is `/usr`.

The build system looks for `apr-1-config` at `$APR/bin/apr-1-config`, or
`$APR` should be the path of `apr-1-config` itself. Similarly for the
path to `apu-1-config` in `$APU` or `$APU/bin/apu-1-config`.

`OPENSSL` should specify the root of the install (e.g., `/opt/local`). The
headers should be in `$OPENSSL/include/openssl` and libraries in `$OPENSSL/lib`.

`ZLIB` should specify the root of the install. The headers should be in
`$ZLIB/include` and libraries in `$ZLIB/lib`.

The `BROTLI` and `GSSAPI` dependencies are optional.

`BROTLI` should be the path to the installation of the Brotli compression
library; for example, `BROTLI=/usr/local`. The includes should be in
`$BROTLI/include/brotli` and the libraries in `$BROTLI/lib`.

`GSSAPI` should be the path to the installation of a package that provides
the GSSAPI implementation such as Kerberos5 or Heimdal. SCons will look
for the configuration program `$GSSAPI/bin/krb5-config`.

**Note:** Do not use the `GSSAPI` switch on Windows; it provides the SSPI API
which Serf uses by default on that platform.


If you wish to use VPATH-style builds (where objects are created in a
distinct directory from the source), you can use:

    ```shell
    scons -Y /path/to/serf/source
    ```

If you plan to install the library on a system that uses different
paths for architecture dependent files, specify `LIBDIR`. `LIBDIR` defaults
to `/usr/local/lib` otherwise. Example for a 64 bit GNU/Linux system:

    ```shell
    scons PREFIX=/usr/ LIBDIR=/usr/lib64
    ```

At any point, the current settings can be examined:

    ```shell
    scons --help
    ```

#### 2.2.2 Running the test suite

    ```shell
    scons check
    ```

Some tests take a long time to run, for example a 4GB request. These can
be enabled by passing `ENABLE_SLOW_TESTS` on the command line:

    ```shell
    scons check ENABLE_SLOW_TESTS=1
    ```

#### 2.2.3 Installing Apache Serf

    ```shell
    scons install
    ```

Note that the `PREFIX` variable should have been specified in a previous
invocation of scons (and saved into `.saved_config`), or it can be
specified on the install command line:

    ```shell
    scons PREFIX=/some/path install
    ```

Distribution package maintainers regularly install to a buildroot, and
would normally use something like below in their build systems, with
placeholders for the specific paths:

    ```shell
    scons PREFIX=/usr/ LIBDIR=/usr/lib64
    scons install --install-sandbox=/path/to/buildroot
    ```

#### 2.2.4 Cleaning up the build

    ```shell
    scons -c
    ```

### 2.3 CMake build system

Get the sources, either a release tarball or by checking out the
official repository. The CMake build system currently only exists in
trunk and it will be included in the 1.5 release.

The process for building on Unix and Windows is the same.

    ```shell
    cmake -B out [build options]
    cmake --build out
    ```

or, with a multi-config generator:

    ```shell
    cmake --build out --config Release
    ```

`out` in the commands above is the build directory used by CMake.

Build options can be added, for example:

    ```shell
    cmake -B out -DCMAKE_INSTALL_PREFIX=/usr/local/serf -DSKIP_TESTS=ON
    ```

Build options can be listed using:

    ```shell
    cmake -LH
    ```

By default, CMake will look for dependencies in `${CMAKE_SEARCH_PREFIX}`,
which you can override on the command line, e.g.::

    ```shell
    cmake -DCMAKE_SEARCH_PREFIX=/opt
    ```

The search for each the five dependencies can be modified by setting their
`*_ROOT` CMake variables (note that variable name case is important):

    ```shell
    cmake -DAPR_ROOR=/path/to/apr \
          -DAPRUtil_ROOT=/path/to/apr-util \
          -DOPENSSL_ROOT_DIR=/path/to/openssl \
          -DZLIB_ROOT=/path/to/zlib \
          -DBrotli_ROOT=/path/to/brotli \
          -DGSSAPI_ROOT=/path/to/kerberos5
    ```

#### 2.3.1 MacOS specifics

The CMake build system can search for dependencies from Homebrew or
MacPorts: use `cmake -DUSE_HOMEBREW=ON` to search for Homebrew packages,
or `cmake -DUSE_MACPORTS=ON` to search installed MacPorts. Just not both.

#### 2.3.2 Windows tricks

Modern versions of Microsoft Visual Studio provide support for
CMake projects out of the box, including intellisense, integrated
options editor, test explorer, and more.
In order to use it for Serf, open the source directory with
Visual Studio, and the configuration should start automatically.
For editing the cache (options), do right-click to the CMakeLists.txt
file and clicking `CMake Settings for Serf` will open the
editor. After the required settings are configured, hit `F7` in
order to build. For more info, check
[this article](https://learn.microsoft.com/en-us/cpp/build/cmake-projects-in-visual-studio).

There is a useful tool for bootstrapping the dependencies,
`vcpkg`. It provides ports for most of Serf's dependencies,
which then could be installed via a single command.
To start using it, download the registry from GitHub, bootstrap
vcpkg, and install the dependencies:

    ```shell
    git clone https://github.com/microsoft/vcpkg
    cd vcpkg && .\bootstrap-vcpkg.bat -disableMetrics
    .\vcpkg install apr apr-util [any other dependency]
    ```

After this is done, `vcpkg` can be integrated into CMake by setting
the vcpkg toolchain in the `CMAKE_TOOLCHAIN_FILE` option. In order to
do this with Visual Studio, open the CMake cache editor as explained in
the previous step, and put the following into the "CMake toolchain
file" field where `VCPKG_ROOT` is the path to the vcpkg registry:

    ```shell
    <VCPKG_ROOT>/scripts/buildsystems/vcpkg.cmake
    ```

#### 2.3.3 Running the test suite

To run the test suite, go to the CMake output directory, then:

    ```shell
    ctest
    ```

or, with a multi-config generator:

    ```shell
    ctest -C Release
    ```

This is equivalent to:

    ```shell
    cmake --build out --target test
    ```

or:

    ```shell
    cmake --build out --config Release --target test
    ```

or, on Windows using the Visual Studio generator:

    ```shell
    cmake --build out --config Release --target run_tests
    ```

Some tests take a long time to run, for example a 4GB request. These can
be enabled by passing ENABLE_SLOW_TESTS on the command line:

    ```shell
    cmake -DENABLE_SLOW_TESTS=ON
    ```

#### 2.3.4 Installing Apache Serf

    ```shell
    cmake --build out --target install
    cmake --build out --config Release --target install
    ```
