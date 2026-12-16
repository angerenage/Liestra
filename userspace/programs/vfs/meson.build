vfs_include = include_directories('include')

vfs_client = static_library('vfs_client',
	sources : files('lib/path.c', 'lib/vfs.c'),
	c_args : userspace_c_args,
	include_directories : [userspace_runtime_inc, vfs_include],
	pic : false,
	install : false,
)

vfs_dep = declare_dependency(
	include_directories : vfs_include,
	link_with : vfs_client,
)

vfs_src = files('src/main.c', 'src/server.c', 'src/identity.c', 'src/identity_bind.c', '../context_manager/lib/context_manager.c', '../identity_manager/lib/identity_manager.c')

vfs_elf = executable('vfs.elf',
	sources : vfs_src,
	c_args : userspace_c_args,
	include_directories : [userspace_inc, include_directories('../context_manager/include', '../identity_manager/include')],
	dependencies : [vfs_dep, registry_publication_dep],
	link_whole : userspace_crt,
	link_with : userspace_link_libs,
	link_args : userspace_link_args,
	install : false,
	link_depends : files(userspace_linker_file),
)

userspace_programs += vfs_elf

if get_option('tests')
	hosted_test_suites += [{
		'name': 'vfs_identity',
		'sources': files('test/identity.c', 'src/identity_bind.c'),
		'include_directories': [include_directories('../../include', 'src', '../identity_manager/include')],
		'link_target': 'base',
		'suites': ['unit', 'userspace'],
	}]
endif
