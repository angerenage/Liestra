argon2_inc = include_directories('argon2/include', 'argon2/src')

argon2_sources = files(
		'argon2/src/argon2.c',
		'argon2/src/core.c',
		'argon2/src/encoding.c',
		'argon2/src/ref.c',
		'argon2/src/blake2/blake2b.c',
)

userspace_argon2 = static_library('userspace_argon2',
	sources : argon2_sources,
	c_args : freestanding_c_args + ['-fno-pic', '-fno-pie', '-DARGON2_NO_THREADS', '-DUINT64_C(x)=x##ULL'] + platform_userspace_c_args,
	include_directories : [argon2_inc, include_directories('../../include/libc', '../../include')],
	pic : false,
	install : false,
)

userspace_argon2_dep = declare_dependency(
	link_with : userspace_argon2,
	include_directories : argon2_inc
)

if get_option('tests')
	argon2_hosted_dep = declare_dependency(
		sources : argon2_sources,
		include_directories : argon2_inc,
		compile_args : ['-DARGON2_NO_THREADS'],
	)
endif

license_files += [[files('argon2/LICENSE')[0], 'Argon2/LICENSE.txt']]
